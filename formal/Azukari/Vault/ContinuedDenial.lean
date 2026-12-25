import Azukari.Vault.History

namespace Azukari.Vault.ContinuedDenial

open Azukari.Storage History IssueConsistency GuardedOperations

/-- Keep the lookup key and scope fixed. A revoked hash is occupied, but
    erasure releases it. Only a successful reassignment matters, including
    one to a different internal ID. Failed insertions may reuse the hash.
    Non-reassignment is an external assumption on the later writes. The
    store keeps no history of erased hashes. Held readers are unaffected. -/
def NotReassigned (hash : String) (s : State) : List Write → Prop
  | [] => True
  | .insert a :: rest =>
    (a.ctx.digest a.token = hash → (transition s.db { a with write.usage := s.usage }).issued = none) ∧
    NotReassigned hash (History.issue s a) rest
  | .modify c :: rest => NotReassigned hash (change s c) rest

private def Inactive (s : State) (hash : String) : Prop :=
  ∀ r, s.db.table hash = some r → r.stored.status ≠ .active

/-- A successful mutation removes an active lookup. No mutation can create one. -/
private theorem change_inactive (s : State) (c : Change) (hash : String)
    (blocked : Inactive s hash ∨ hash = c.ctx.digest c.token ∧
      (changeRecord false c.ctx s.db.table c.token c.action c.policy c.stamp c.writes).2 = true) :
    Inactive (change s c) hash := by
  intro r found
  rw [lookup_agrees] at found
  rw [(mutation_boundary ..).2 rfl] at found blocked
  unfold mutateToken at found blocked
  cases atHash : fetch c.ctx s.db.table (c.ctx.digest c.token) with
  | none =>
    simp [atHash] at found blocked
    exact blocked _ found
  | some old =>
    simp only [atHash] at found blocked
    cases ok : (mutate old.id old.stored c.action c.policy c.stamp c.writes).2 with
    | false =>
      simp [ok] at found blocked
      exact blocked _ found
    | true =>
      by_cases same : hash = c.ctx.digest c.token
      · simp only [ok, if_true, afterMutation, same] at found
        split at found
        · contradiction
        cases found
        exact committed_inactive _ _ _ _ _ _ ok
      · simp [ok, afterMutation, same] at found blocked
        exact blocked _ found

private theorem stays_inactive (s : State) (hash : String) (later : List Write)
    (blocked : Inactive s hash) (safe : NotReassigned hash s later) :
    Inactive (later.foldl applyWrite s) hash := by
  induction later generalizing s with
  | nil => exact blocked
  | cons op rest ih =>
    cases op with
    | modify m => exact ih _ (change_inactive _ _ _ (.inl blocked)) safe
    | insert a =>
      obtain ⟨unassigned, next⟩ := safe
      apply ih _ _ next
      let b : Attempt := { a with write.usage := s.usage }
      have spec := transition_correct s.db b
      intro r found
      change (transition s.db b).records.table hash = some r at found
      cases h : (transition s.db b).issued with
      | none =>
        rw [spec.rollback h] at found
        exact blocked r found
      | some t =>
        have ok : (transition s.db b).issued.isSome = true := by rw [h]; rfl
        have other : hash ≠ b.ctx.digest b.token := by
          intro same
          have rejected : (transition s.db b).issued = none := unassigned same.symm
          rw [rejected] at h
          contradiction
        apply blocked r
        simpa [Records.table, (spec.publish ok).2.1, List.lookup_cons, beq_eq_false_iff_ne.mpr other]
          using found

/-- Every fresh lookup using the original token and lookup keys still fails
    after any mix of writes, even with new grants or erasure after revocation.
    A batch fails wherever the old token occurs. -/
theorem denied_after_writes (s : State) (c : Change)
    (committed : (changeRecord false c.ctx s.db.table c.token c.action c.policy c.stamp c.writes).2 = true)
    (later : List Write) (safe : NotReassigned (c.ctx.digest c.token) (change s c) later)
    (req : ReadRequest String) (same : req.token = c.token) :
    let db := (later.foldl applyWrite (change s c)).db.table
    resolveToken c.ctx db req = none ∧
      ∀ batch, req ∈ batch → resolveBatch c.ctx db batch = none := by
  intro db
  have blocked := stays_inactive _ _ _ (change_inactive s c _ (.inr ⟨rfl, committed⟩)) safe
  have denied : resolveToken c.ctx db req = none := by
    cases h : resolveToken c.ctx db req with
    | none => rfl
    | some snap =>
      obtain ⟨r, ⟨found, _⟩, active, _⟩ := (resolve_token_iff ..).mp h
      rw [same] at found
      exact (blocked r found active).elim
  exact ⟨denied, fun batch mem => failed_lookup_aborts_batch _ _ batch mem denied⟩

private def before : State :=
  ⟨⟨[("old", ⟨"a", [97], "v1", ⟨storedRows [], none⟩, fun _ => .bytes [65]⟩)],
      fun _ => ⟨"key", 1⟩⟩, fun _ => 1⟩

private def revokeOld : Change :=
  ⟨⟨[97], "v1", fun _ => "old"⟩, ⟨List.replicate 64 97, (Token.valid_token_iff _).mp (by decide)⟩,
    .revoke, fun _ _ => true, 1, 1⟩

/-- A failed erasure can be retried. An issue under another hash is harmless. -/
example (a : Attempt) (other : a.ctx.digest a.token ≠ "old") :
    let req : ReadRequest String := ⟨revokeOld.token, fun _ _ => true, fun _ _ => some .full⟩
    let later : List Write := [.modify { revokeOld with action := .erase },
      .modify { revokeOld with action := .erase, writes := 2 }, .insert a]
    let after := later.foldl applyWrite (change before revokeOld)
    (resolveToken revokeOld.ctx before.db.table req).isSome = true ∧
      resolveToken revokeOld.ctx after.db.table req = none := by
  intro req later after
  exact ⟨rfl, (denied_after_writes before revokeOld rfl later
    ⟨fun eq => (other eq).elim, trivial⟩ req rfl).1⟩

end Azukari.Vault.ContinuedDenial
