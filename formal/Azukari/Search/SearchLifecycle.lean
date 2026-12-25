import Azukari.Search.IndexConsistency
import Azukari.Search.SearchExact
import Azukari.Vault.MutationConsistency

namespace Azukari.Search

open Azukari.Authorization Azukari.Record Azukari.Vault Azukari.Storage

/-- Outcomes for the same ID and requested field at search time. -/
structure RowGrants where
  searchAllowed : Bool
  permission : Option Disclosure
  resolveAllowed : Bool
  permissions : String → Option Disclosure

namespace IndexWrite

variable {ι : Type} (w : IndexWrite ι)

/-- Follow one fresh ID, using the commit result of the indexed issue. -/
def initialStatus : Status :=
  let valid := (normalize w.req.fields w.req.nullable (some w.req.input)).isSome && w.req.encoded
  (issue w.req.policy valid w.persisted.2).getD .missing

theorem initial_status_eq :
    w.initialStatus = if w.persisted.2 then .active else .missing := by
  unfold initialStatus
  cases ok : w.persisted.2 with
  | false => simp [issue]
  | true =>
    obtain ⟨_, allowed, ⟨out, norm⟩, encoded⟩ := (w.persisted_atomic.1.mp ok).1
    simp [issue, (authorized_iff ..).mpr allowed, encoded, (normalize_iff _ w.req.unique _ _ out).mpr norm]

/-- Model this ID's contribution to PdoRecordLookup::candidates. Assume a complete
    snapshot, the same schema and index key, successful query encoding, and one
    row per ID and tag. Revocation hides the row even if tags remain stored. -/
def candidates (status : Status) (q : Query) (g : RowGrants) : List Candidate :=
  let rows := w.persisted.1
  if status == .active && rows.token && rows.payload && rows.tags.contains (w.tag q.field q.value)
  then [⟨false, g.searchAllowed, g.permission, g.resolveAllowed, g.permissions, w.payload⟩]
  else []

/-- Matching visible inputs must produce a result, with disclosure determined
    solely by the resolve grants. Other IDs may have identical projections. -/
theorem issued_match_found (q : Query) (g : RowGrants) (ok : w.persisted.2 = true)
    (fields : q.fields = w.req.fields) (indexes : q.indexes = w.indexes)
    (schema : SearchEligible q.indexes q.field q.searchAllowed q.permission)
    (row : SearchPermitted g.searchAllowed g.permission) (allowed : g.resolveAllowed = true)
    (value : w.req.input.get q.field = .bytes q.value) :
    searchExact q (w.candidates w.initialStatus q g) =
      some [discloseRecord w.req.fields w.payload g.permissions q.masks] := by
  have indexed : q.field ∈ w.indexes := indexes ▸ schema.1
  have tag := (w.stored_tag_iff (w.tag q.field q.value)).mpr
    ⟨ok, q.field, indexed, q.value, value, rfl⟩
  have exactValue := (w.committed_value ok (w.valid.2.2 indexed) q.value).mpr value
  have stored := w.persisted_atomic.2.1 ok
  have hasToken : w.persisted.1.token = true := by rw [stored]; rfl
  have hasPayload : w.persisted.1.payload = true := by rw [stored]; rfl
  simp [candidates, initial_status_eq, ok, hasToken, hasPayload, tag, searchExact,
    can_start_search_iff, schema, selected_iff, Qualifies, Eligible, row, allowed,
    ExactMatch, exactValue, fields]

theorem failed_issue_not_searchable (q : Query) (g : RowGrants) (failed : w.persisted.2 = false) :
    w.candidates w.initialStatus q g = [] := by
  simp [initial_status_eq, failed, candidates]

/-- Later serialized mutations cannot restore visibility. As in Lifecycle,
    permitted mutations here have committed successfully. -/
theorem inactive_excluded (id : ι) (s : Status) (inactive : s ≠ .active)
    (later : List (Mutation × Policy ι)) (q : Query) (g : RowGrants) :
    w.candidates (run id s later) q g = [] := by
  simp [candidates, beq_eq_false_iff_ne.mpr (inactive_stays_inactive id s inactive later)]

theorem after_mutation_excluded (id : ι) (action : Mutation) (p : Policy ι)
    (grant : OperationPermitted p (action.request id))
    (later : List (Mutation × Policy ι)) (q : Query) (g : RowGrants)
    (before after : List Candidate) :
    let status := run id w.initialStatus ((action, p) :: later)
    searchExact q (before ++ w.candidates status q g ++ after) =
      searchExact q (before ++ after) := by
  have gone : step id w.initialStatus (action, p) ≠ .active := by
    rw [← authorized_iff] at grant
    cases action <;> cases w.initialStatus <;> simp_all [step, revoke, erase]
  have skip := w.inactive_excluded id _ gone later q g
  change searchExact q (before ++ w.candidates (run id (step id w.initialStatus (action, p))
    later) q g ++ after) = _
  rw [skip, List.append_nil]

/-- The joined rows for the newly issued ID agree with the abstract lifecycle. -/
def initialToken : StoredToken := ⟨w.persisted.1, none⟩

theorem initial_token_status : w.initialToken.status = w.initialStatus := by
  rw [initial_status_eq]
  cases ok : w.persisted.2 with
  | false => simp [initialToken, w.persisted_atomic.2.2 ok, StoredToken.status, emptyRows]
  | true => simp [initialToken, w.persisted_atomic.2.1 ok, StoredToken.status, storedRows]

/-- With the same snapshot of other IDs, a denied or rolled-back mutation
    preserves search results. Only a committed mutation removes this ID. -/
theorem search_after_write (id : ι) (action : Mutation) (p : Policy ι) (stamp writes : Nat)
    (q : Query) (g : RowGrants) (before after : List Candidate) :
    let result := mutate id w.initialToken action p stamp writes
    searchExact q (before ++ w.candidates result.1.status q g ++ after) =
      if result.2 then searchExact q (before ++ after)
      else searchExact q (before ++ w.candidates w.initialStatus q g ++ after) := by
  have correct := mutation_consistent id w.initialToken action p stamp writes
  dsimp only
  cases ok : (mutate id w.initialToken action p stamp writes).2 with
  | false => rw [correct.2.1 ok, w.initial_token_status]; rfl
  | true =>
    rw [(correct.2.2 ok).1, w.initial_token_status]
    exact w.after_mutation_excluded id action p (correct.1.mp ok).2.1 [] q g before after

private def issued : IndexWrite Nat :=
  ⟨⟨false, fun _ _ => true, ["city"], by decide, fun _ => false,
    ⟨["city"], by decide, fun _ => .bytes [65]⟩, true⟩,
    [97], ["city"], (valid_schema_iff _ _ _ (by decide)).mp (by decide),
    fun _ _ => "tag", "key", 3, fun _ => 0⟩

private def query : Query := ⟨["city"], ["city"], fun _ => none, "city", [65], true, some .full⟩
private def grants : RowGrants := ⟨true, some .full, true, fun _ => none⟩

example : searchExact query (issued.candidates issued.initialStatus query grants) =
    some [[("city", ⟨.denied, .unavailable, none⟩)]] := rfl
example : issued.candidates .revoked query grants = [] := rfl
example : issued.candidates .missing query grants = [] := rfl

end IndexWrite
end Azukari.Search
