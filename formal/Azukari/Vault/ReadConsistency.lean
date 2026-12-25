import Azukari.Vault.History
import Azukari.Storage.ReadSnapshot
import Azukari.Search.AuthorizedSearch

namespace Azukari.Vault.ReadConsistency

open Azukari.Authorization Azukari.Record Azukari.Storage Azukari.Search
open History GuardedOperations IssueConsistency

private abbrev Entry := String × IndexedQuery.Row

variable (s : State)

private theorem lookup_member (es : List Entry) (unique : (es.map Prod.fst).Nodup)
    (hash : String) (row : IndexedQuery.Row) :
    es.lookup hash = some row ↔ (hash, row) ∈ es := by
  induction es with
  | nil => simp
  | cons e es ih =>
    obtain ⟨k, r⟩ := e
    obtain ⟨fresh, tail⟩ := List.nodup_cons.mp unique
    by_cases eq : hash = k
    · subst k
      have absent : (hash, row) ∉ es := fun mem => fresh (List.mem_map.mpr ⟨_, mem, rfl⟩)
      simp [absent, eq_comm]
    simp [List.lookup_cons, beq_eq_false_iff_ne.mpr eq, ih tail, eq]

theorem stored {q : IndexedQuery} (inv : Invariant q s) (r : IndexedQuery.Row) :
    r ∈ s.db.rows ↔ ∃ h, s.db.table h = some r := by
  simp only [Records.rows, List.mem_map, Records.table, lookup_member _ inv.hashes]
  constructor
  · rintro ⟨⟨h, row⟩, mem, rfl⟩
    exact ⟨h, mem⟩
  · rintro ⟨h, mem⟩
    exact ⟨(h, r), mem, rfl⟩

open RequestConsistency ReaderLifecycle

def projectionFor {α : Type} (scope : Scope α) (p : Authorizer α String)
    (query : Query) (r : IndexedQuery.Row) :=
  discloseRecord scope.fields r.payload (p (vaultRequest scope .resolve (some r.id))).fields query.masks

/-- A batch may contain the same token with different decisions. Pin the
    position of this decision, without assuming any of the others agree. -/
private theorem batch_position (ctx : Lookup) (req : ReadRequest String) (snap : Snapshot String)
    (hit : resolveToken ctx s.db.table req = some snap)
    (pre post : List (ReadRequest String)) (out : List (Snapshot String))
    (ok : resolveBatch ctx s.db.table (pre ++ req :: post) = some out) :
    out[pre.length]? = some snap := by
  have eq := batch_equivalent ctx s.db.table (pre ++ req :: post)
  unfold EquivalentBatch at eq
  rw [eq] at ok
  clear eq
  induction pre generalizing out with
  | nil =>
    simp [List.mapM_cons, hit, Option.bind_eq_some] at ok
    obtain ⟨_, _, rfl⟩ := ok
    rfl
  | cons _ _ ih =>
    simp [List.mapM_cons, Option.bind_eq_some, -List.mapM_append] at ok
    obtain ⟨_, _, _, tail, rfl⟩ := ok
    exact ih _ tail

/-- On a common snapshot, every authorized search result is backed by a
    stored hash. For a matching token version and the same Resolve decision,
    a successful lazy read gives the same value as the search projection.
    Assume valid plaintext and stable, successful masks as in DiscloseRecord.
    No constraint on the policy observed by other batch occurrences. -/
theorem search_and_read {α : Type} (scope : Scope α) (p : Authorizer α String)
    (query : Query) (tag : String → List UInt8 → String)
    (inv : Invariant (AuthorizedSearch.indexed scope p query tag) s)
    (start : SearchCalls) (calls : String → Calls) (out : List ProjectedRecord)
    (ok : runSearch (bindQuery scope p query) start
      (AuthorizedSearch.attempts scope p query tag s.db.rows calls) = some out) :
    ∃ rows : List IndexedQuery.Row,
      (∀ r, r ∈ rows ↔ (∃ h, s.db.table h = some r) ∧
        AuthorizedSearch.AuthorizedMatch scope p query r) ∧
      (rows.map TokenEntry.id).Pairwise (· ≤ ·) ∧ (rows.map TokenEntry.id).Nodup ∧
      out = rows.map (projectionFor scope p query) ∧
      ∀ r ∈ rows, ∀ (ctx : Lookup) (t : Token), ctx.schema = scope.schema →
        ctx.version = r.version → s.db.table (ctx.digest t) = some r → ∃ snap,
          resolveToken ctx s.db.table (readRequest scope p t) = some snap ∧
          (∀ pre post batch,
            resolveBatch ctx s.db.table (pre ++ readRequest scope p t :: post) = some batch →
            batch[pre.length]? = some snap) ∧
          ∀ field, (read ⟨snap, scope.fields, query.masks⟩ none field none).value =
            (projectionFor scope p query r).lookup field := by
  obtain ⟨_, _, rows, members, ordered, unique, rfl⟩ :=
    AuthorizedSearch.successful_search scope p query tag _ inv.ids inv.indexed start calls out ok
  refine ⟨rows, fun r => by rw [members, stored s inv], ordered, unique, rfl, ?_⟩
  intro r mem ctx t same version found
  obtain ⟨_, schema, active, _, grant, _⟩ := (members r).mp mem
  let snap : Snapshot String := ⟨r.id, r.payload, (p (vaultRequest scope .resolve (some r.id))).fields⟩
  have hit : resolveToken ctx s.db.table (readRequest scope p t) = some snap :=
    (resolve_token_iff ..).mpr ⟨r, ⟨found, schema.trans same.symm, version.symm, by simp [active]⟩,
      active, grant, rfl⟩
  exact ⟨snap, hit, batch_position s ctx _ snap hit, fun _ => rfl⟩

/-- A live or revoked ID has at most one lookup hash in this snapshot. -/
theorem same_hash (ids : (s.db.rows.map TokenEntry.id).Nodup)
    {h k : String} {r row : IndexedQuery.Row} (left : s.db.table h = some r)
    (right : s.db.table k = some row) (same : r.id = row.id) : h = k := by
  rw [Records.rows, List.map_map, List.Nodup, List.pairwise_map] at ids
  have distinct : ∀ ⦃x⦄, x ∈ s.db.entries → ∀ ⦃y⦄, y ∈ s.db.entries → x.2.id = y.2.id → x = y :=
    List.Pairwise.forall_of_forall_of_flip (fun _ _ _ => rfl)
      (ids.imp fun ne eq => False.elim (ne eq)) (ids.imp fun ne eq => False.elim (ne eq.symm))
  have mem {k x} (atKey : s.db.table k = some x) : (k, x) ∈ s.db.entries := by
    obtain ⟨_, _, eq, _⟩ := List.lookup_eq_some_iff.mp atKey
    simp [eq]
  exact congrArg Prod.fst (distinct (mem left) (mem right) same)

/-- A committed write blocks the affected ID on all fresh paths, even if a
    search callback still holds the old candidates. Other IDs can still match.
    No assumption about the position of the failed lookup in a batch. -/
theorem committed_change (q : IndexedQuery) (inv : Invariant q s) (c : Change)
    (row : IndexedQuery.Row) (found : fetch c.ctx s.db.table (c.ctx.digest c.token) = some row)
    (ok : (mutate row.id row.stored c.action c.policy c.stamp c.writes).2 = true)
    (req : ReadRequest String) (same : req.token = c.token)
    (batch : List (ReadRequest String)) (member : req ∈ batch) :
    let current := change s c
    let buffered := ReadSnapshot.drain (some s.db.rows) (q.candidates s.db.rows)
    resolveToken c.ctx current.db.table req = none ∧
      resolveBatch c.ctx current.db.table batch = none ∧
      row.id ∉ (q.hits (ReadSnapshot.visible buffered.2 current.db.rows)).map TokenEntry.id := by
  intro current buffered
  have view : current.db.table = afterMutation s.db.table (c.ctx.digest c.token) row
      (mutate row.id row.stored c.action c.policy c.stamp c.writes).1 := by
    rw [show current = change s c from rfl, lookup_agrees, (mutation_boundary ..).2 rfl]
    simp [mutateToken, found, ok]
  have failed : resolveToken c.ctx current.db.table req = none := by
    rw [view, ← same]
    exact fresh_read_after_mutation _ _ _ _ _ _ _ _ ok
  refine ⟨failed, failed_lookup_aborts_batch _ _ _ member failed, ?_⟩
  have after : Invariant q current := preserve q s [.modify c] inv trivial
  have prior := ((lookup_iff ..).mp found).1
  intro hit
  obtain ⟨r, mem, eq⟩ := List.mem_map.mp hit
  simp only [buffered, ReadSnapshot.drain_complete, ReadSnapshot.visible, Option.getD_none] at mem
  obtain ⟨m, expected, _⟩ := (q.hit_iff ..).mp mem
  obtain ⟨h, lookup⟩ := (stored current after r).mp m
  rw [view, afterMutation] at lookup
  split at lookup
  · split at lookup
    · contradiction
    cases lookup
    exact committed_inactive _ _ _ _ _ _ ok expected.2.1
  next other =>
    exact other (same_hash s inv.ids lookup prior eq)

private def scope : Scope Nat := ⟨7, [97], ["city", "building"]⟩
private def grants : Authorizer Nat String := fun a =>
  if a.operation == .search then ⟨true, fun _ => some .full⟩
  else ⟨true, fun f => if f == "building" then some .masked else none⟩
private def query : Query :=
  ⟨[], ["city"], fun _ => some (fun _ => [42]), "city", [65], false, none⟩
private def tag (_ : String) (_ : List UInt8) := "tag"
private def sample : State :=
  ⟨⟨[("h", ⟨"a", [97], "v1", ⟨storedRows ["tag"], none⟩, fun _ => .bytes [65]⟩)],
      fun _ => ⟨"key", 1⟩⟩, fun _ => 1⟩

/-- The searched field can be hidden by the separate Resolve decision. -/
example : Invariant (AuthorizedSearch.indexed scope grants query tag) sample := by
  constructor
  · decide
  · decide
  · intro r mem
    simp [sample, Records.rows] at mem
    subst r
    intro _ _ _ _ _ _
    exact List.mem_cons_self
  · intro k; exact Nat.succ_le_succ (Nat.zero_le _)
  · intro _ _; exact Nat.zero_lt_succ _

#guard runSearch (bindQuery scope grants query) {}
    (AuthorizedSearch.attempts scope grants query tag sample.db.rows fun _ => {}) ==
  some [[("city", ⟨.denied, .unavailable, none⟩), ("building", ⟨.masked, .present, some [42]⟩)]]

/-- A successful revoke changes discovery on the next search with identical grants. -/
private def revokeSample : Change :=
  ⟨⟨[97], "v1", fun _ => "h"⟩,
    ⟨List.replicate 64 97, (Token.valid_token_iff _).mp (by decide)⟩,
    .revoke, fun _ _ => true, 1, 1⟩

#guard runSearch (bindQuery scope grants query) {}
    (AuthorizedSearch.attempts scope grants query tag (change sample revokeSample).db.rows
      fun _ => {}) == some []

end Azukari.Vault.ReadConsistency
