import Azukari.Vault.ReadConsistency

namespace Azukari.Vault.ContinuedDenial

open Azukari.Search Azukari.Storage History IssueConsistency GuardedOperations

/-- The store keeps no history of erased hashes or IDs. Exclude successful
    assignments of the selected identity in later writes. Failed insertions
    (including collisions with a revoked token) are allowed. -/
def Unassigned (p : String → String → Prop) (s : State) : List Write → Prop
  | [] => True
  | .insert a :: rest =>
    (p (a.ctx.digest a.token) a.id → (transition s.db { a with write.usage := s.usage }).issued = none) ∧
    Unassigned p (History.issue s a) rest
  | .modify c :: rest => Unassigned p (change s c) rest

/-- Keep lookup keys fixed. Revocation leaves the hash occupied. Erasure
    frees it, so continued denial assumes no new publication at that hash.
    This restriction concerns fresh lookups only, never held readers. -/
abbrev NotReassigned (hash : String) := Unassigned (fun h _ => h = hash)

/-- A mutation cannot create an active row. -/
private theorem active_before_change (s : State) (c : Change) (h : String) (r : IndexedQuery.Row)
    (active : r.stored.status = .active) (seen : (change s c).db.table h = some r) :
    s.db.table h = some r ∧
    (h = c.ctx.digest c.token →
      (changeRecord false c.ctx s.db.table c.token c.action c.policy c.stamp c.writes).2 = false) := by
  rw [lookup_agrees] at seen
  rw [(mutation_boundary ..).2 rfl] at seen ⊢
  unfold mutateToken at seen ⊢
  cases found : fetch c.ctx s.db.table (c.ctx.digest c.token) with
  | none =>
    simp [found] at seen
    exact ⟨seen, fun _ => rfl⟩
  | some old =>
    cases ok : (mutate old.id old.stored c.action c.policy c.stamp c.writes).2 with
    | false =>
      simp [found, ok] at seen
      exact ⟨seen, fun _ => rfl⟩
    | true =>
      simp only [found, ok, if_true, afterMutation] at seen
      split at seen
      · split at seen
        · contradiction
        cases seen
        exact (committed_inactive _ _ _ _ _ _ ok active).elim
      · exact ⟨seen, fun eq => by contradiction⟩

private theorem active_before_writes (p : String → String → Prop) (ops : List Write)
    (start : State) (safe : Unassigned p start ops) (h : String) (r : IndexedQuery.Row)
    (matchKey : p h r.id)
    (seen : (ops.foldl applyWrite start).db.table h = some r)
    (active : r.stored.status = .active) : start.db.table h = some r := by
  induction ops generalizing start with
  | nil => exact seen
  | cons op rest ih =>
    cases op with
    | modify m => exact (active_before_change start m h r active (ih _ safe seen)).1
    | insert a =>
      obtain ⟨fresh, next⟩ := safe
      let b : Attempt := { a with write.usage := start.usage }
      have prior : (transition start.db b).records.table h = some r := ih _ next seen
      have spec := transition_correct start.db b
      cases t : (transition start.db b).issued with
      | none => rwa [spec.rollback t] at prior
      | some token =>
        have published := spec.publish (by rw [t]; rfl)
        simp only [Records.table, published.2.1, List.lookup_cons] at prior
        split at prior
        · rename_i eq
          cases prior
          have key : h = b.ctx.digest b.token := by simpa using eq
          subst h
          rw [show (transition start.db b).issued = none from fresh matchKey] at t
          contradiction
        · exact prior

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
  have denied : resolveToken c.ctx db req = none := by
    cases h : resolveToken c.ctx db req with
    | none => rfl
    | some snap =>
      obtain ⟨r, ⟨found, _⟩, active, _⟩ := (resolve_token_iff ..).mp h
      rw [same] at found
      have prior := active_before_writes _ _ _ safe _ r rfl found active
      rw [(active_before_change s c _ r active prior).2 rfl] at committed
      contradiction
  exact ⟨denied, fun batch mem => failed_lookup_aborts_batch _ _ batch mem denied⟩

/-- The original ID stays inactive at every lookup hash, even if its
    former hash is reassigned to another ID after erasure. Both resolve_token_iff
    and IndexedQuery.hit_iff require an active row (ReadConsistency.stored
    connects search rows to lookups on an invariant snapshot). -/
theorem id_stays_inactive (s : State) (c : Change) (row : IndexedQuery.Row)
    (ids : (s.db.rows.map TokenEntry.id).Nodup) (found : s.db.table (c.ctx.digest c.token) = some row)
    (ok : (changeRecord false c.ctx s.db.table c.token c.action c.policy c.stamp c.writes).2 = true)
    (ops : List Write) (safe : Unassigned (fun _ id => id = row.id) (change s c) ops)
    (h : String) (r : IndexedQuery.Row) (same : r.id = row.id)
    (seen : (ops.foldl applyWrite (change s c)).db.table h = some r) : r.stored.status ≠ .active := by
  intro active
  have prior := active_before_writes _ _ _ safe _ r same seen active
  obtain ⟨earlier, blocked⟩ := active_before_change s c h r active prior
  rw [blocked (ReadConsistency.same_hash s ids earlier found same)] at ok
  contradiction

private def original : IndexedQuery.Row := ⟨"a", [97], "v1", ⟨storedRows [], none⟩, fun _ => .bytes [65]⟩

private def before : State :=
  ⟨⟨[("old", original)], fun _ => ⟨"key", 1⟩⟩, fun _ => 1⟩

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

/-- The later issue can have the old hash as long as the ID is different. -/
example (a : Attempt) (fresh : a.id ≠ "a") (h : String) (r : IndexedQuery.Row)
    (same : r.id = "a")
    (seen : (History.issue (change before { revokeOld with action := .erase, writes := 2 }) a).db.table h =
      some r) : r.stored.status ≠ .active :=
  id_stays_inactive before { revokeOld with action := .erase, writes := 2 }
    original (by decide) rfl rfl [.insert a]
    ⟨fun eq => (fresh eq).elim, trivial⟩ h r same seen

end Azukari.Vault.ContinuedDenial
