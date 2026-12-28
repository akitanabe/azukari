import Azukari.Search.DecryptionOrder
import Azukari.Search.SearchLifecycle
import Azukari.Storage.TransactionBoundary

namespace Azukari.Search

open Azukari.Storage Azukari.Record Azukari.Authorization

/-- Conditions at first advance of VaultSearch::searchExact. The field and schema names are
    encodable. tagOK covers key acquisition and other tag failures. storeOK
    includes failure while iterating, even after receiving a valid prefix. -/
structure SearchCalls where
  inTransaction : Bool := false
  schemaOK : Bool := true
  tagOK : Bool := true
  storeOK : Bool := true

abbrev Attempts := List (Candidate × Calls)

/-- PHP JSON_THROW_ON_ERROR rejects invalid UTF-8 in the query. Lean's UTF-8
    validator models that runtime contract. Only reached row calls must succeed. -/
def SearchCompletes (q : Query) (c : SearchCalls) (rows : Attempts) : Prop :=
  MayEnter c.inTransaction ∧ c.schemaOK = true ∧
  SearchEligible q.indexes q.field q.searchAllowed q.permission ∧
  String.validateUTF8 ⟨q.value.toArray⟩ = true ∧ c.tagOK = true ∧ c.storeOK = true ∧
  ∀ r ∈ rows, CallsSucceed q r.1 r.2

def prepareSearch (q : Query) (c : SearchCalls) : Bool :=
  !c.inTransaction && c.schemaOK && canStartSearch q.indexes q.field q.searchAllowed q.permission &&
    String.validateUTF8 ⟨q.value.toArray⟩ && c.tagOK

/-- The schema check precedes the entire loop. A decryption attempt, even
    one that throws, requires authorization at both levels. -/
theorem decryption_authorized (q : Query) (c : SearchCalls) (r : Candidate) (calls : Calls)
    (started : prepareSearch q c = true) (called : Event.decrypt ∈ (inspect q r calls).1) :
    SearchEligible q.indexes q.field q.searchAllowed q.permission ∧
    Eligible r.revoked (SearchPermitted r.searchAllowed r.permission) r.resolveAllowed := by
  simp only [prepareSearch, Bool.and_eq_true, can_start_search_iff] at started
  exact ⟨started.1.1.2, (decrypt_after_grants q r calls called).1⟩

private def scan (q : Query) : Attempts → Option (List ProjectedRecord)
  | [] => some []
  | (row, calls) :: rest => do
    let keep ← (inspect q row calls).2
    let tail ← scan q rest
    return if keep then discloseRecord q.fields row.payload row.permissions q.masks :: tail
      else tail

/-- Models full collection. None denotes VaultException during iteration.
    StreamingSearch tracks any results yielded before the failure. -/
def runSearch (q : Query) (c : SearchCalls) (rows : Attempts) : Option (List ProjectedRecord) :=
  if prepareSearch q c && c.storeOK then scan q rows else none

private theorem scan_iff (q : Query) (rows : Attempts) (out : List ProjectedRecord) :
    scan q rows = some out ↔
      (∀ r ∈ rows, CallsSucceed q r.1 r.2) ∧
      (((rows.map Prod.fst).filter (selectCandidate q)).map fun row =>
        discloseRecord q.fields row.payload row.permissions q.masks) = out := by
  induction rows generalizing out with
  | nil => simp [scan]
  | cons head rows ih =>
    obtain ⟨row, calls⟩ := head
    cases step : (inspect q row calls).2 with
    | none =>
      have failed : ¬CallsSucceed q row calls := by
        intro ok
        have h := (visit_result_iff q row calls _).mpr ⟨ok, rfl⟩
        rw [step] at h
        contradiction
      simp [scan, step, failed]
    | some keep =>
      obtain ⟨ok, eq⟩ := (visit_result_iff ..).mp step
      cases keep <;>
        simp [scan, step, Option.bind_eq_some, ih, ok, List.filter_cons, eq, and_assoc]

theorem run_search_iff (q : Query) (c : SearchCalls) (rows : Attempts)
    (out : List ProjectedRecord) :
    runSearch q c rows = some out ↔
      SearchCompletes q c rows ∧ searchExact q (rows.map Prod.fst) = some out := by
  simp only [runSearch, prepareSearch, SearchCompletes, MayEnter, searchExact, ← can_start_search_iff]
  by_cases allowed : canStartSearch q.indexes q.field q.searchAllowed q.permission = true <;>
    simp [allowed, scan_iff, and_assoc]

theorem search_fails_iff (q : Query) (c : SearchCalls) (rows : Attempts) :
    runSearch q c rows = none ↔ ¬SearchCompletes q c rows := by
  constructor
  · intro failed ok
    have allowed := (can_start_search_iff ..).mpr ok.2.2.1
    have result : ∃ out, searchExact q (rows.map Prod.fst) = some out := by
      simp [searchExact, allowed]
    obtain ⟨out, exactResult⟩ := result
    rw [(run_search_iff ..).mpr ⟨ok, exactResult⟩] at failed
    contradiction
  · intro failed
    cases h : runSearch q c rows with
    | none => rfl
    | some out => exact (failed ((run_search_iff ..).mp h).1).elim

theorem invalid_query_fails (q : Query) (c : SearchCalls) (rows : Attempts)
    (invalid : String.validateUTF8 ⟨q.value.toArray⟩ = false) :
    runSearch q c rows = none := by
  simp [runSearch, prepareSearch, invalid]

theorem row_failure_aborts_search (q : Query) (c : SearchCalls) (rows : Attempts)
    {r : Candidate × Calls} (member : r ∈ rows) (failure : ¬ CallsSucceed q r.1 r.2) :
    runSearch q c rows = none := by
  apply (search_fails_iff ..).mpr
  rintro ⟨_, _, _, _, _, _, all⟩
  exact failure (all r member)

/-- Restrict to the contribution from the newly issued ID. Successful public
    searches recover the projection proved for indexed issuance. -/
theorem issued_match_returned {ι : Type} (w : IndexWrite ι) (q : Query) (g : RowGrants)
    (c : SearchCalls) (rows : Attempts) (complete : SearchCompletes q c rows)
    (source : rows.map Prod.fst = w.candidates w.initialStatus q g)
    (ok : w.persisted.2 = true) (fields : q.fields = w.req.fields) (indexes : q.indexes = w.indexes)
    (row : SearchPermitted g.searchAllowed g.permission) (allowed : g.resolveAllowed = true)
    (value : w.req.input.get q.field = .bytes q.value) :
    runSearch q c rows = some [discloseRecord w.req.fields w.payload g.permissions q.masks] := by
  refine (run_search_iff ..).mpr ⟨complete, ?_⟩
  rw [source]
  exact w.issued_match_found q g ok fields indexes complete.2.2.1 row allowed value

private def city (value : List UInt8) : Query :=
  ⟨["city"], ["city"], fun _ => none, "city", value, true, some .full⟩

private def matchRow : Candidate :=
  ⟨false, true, some .full, true, fun _ => some .full, fun _ => .bytes [65]⟩

#guard (runSearch (city [255]) {} []).isNone
#guard (runSearch (city [227, 129]) {} []).isNone
#guard (runSearch (city []) {} []) == some []
#guard (runSearch (city [65]) {} [(matchRow, {}), (matchRow, { decryptOK := false })]).isNone
#guard (runSearch (city [65]) {} [({ matchRow with resolveAllowed := false },
  { decryptOK := false })]) == some []

end Azukari.Search
