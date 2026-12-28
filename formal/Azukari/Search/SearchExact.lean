import Azukari.Search.SearchEligibility
import Azukari.Search.CandidateEligibility
import Azukari.Search.MatchesExact
import Azukari.Record.DiscloseRecord

namespace Azukari.Search

open Azukari.Authorization Azukari.Record

/-- Selection and projection in VaultSearch::search for a configured schema.
    Assume tag generation (including UTF-8 encoding), ordered candidate retrieval,
    policy calls, decryption, validation and masking succeed when needed.
    SearchFailure models exceptions. No index completeness assumption. -/
structure Query where
  fields : List String
  indexes : List String
  masks : String → Option Mask
  field : String
  value : List UInt8
  searchAllowed : Bool
  permission : Option Disclosure

/-- Policy outcomes and stored contents, independent of when they are read. -/
structure Candidate where
  revoked : Bool
  searchAllowed : Bool
  permission : Option Disclosure
  resolveAllowed : Bool
  permissions : String → Option Disclosure
  payload : String → StoredField

abbrev ProjectedRecord := List (String × DisclosureValue)

def Qualifies (q : Query) (row : Candidate) : Prop :=
  Eligible row.revoked (SearchPermitted row.searchAllowed row.permission) row.resolveAllowed ∧
  ExactMatch (row.payload q.field) q.value

/-- One projection per qualifying candidate in the supplied order. Discovery
    uses Search permissions while the output uses Resolve permissions. -/
inductive ResultsFor (q : Query) : List Candidate → List ProjectedRecord → Prop where
  | empty : ResultsFor q [] []
  | skip {row rows out} : ¬Qualifies q row → ResultsFor q rows out →
      ResultsFor q (row :: rows) out
  | keep {row rows view out} : Qualifies q row →
      RecordProjectionCorrect q.fields row.payload row.permissions q.masks view →
      ResultsFor q rows out → ResultsFor q (row :: rows) (view :: out)

def selectCandidate (q : Query) (row : Candidate) : Bool :=
  canDecryptCandidate row.revoked (canSearch row.searchAllowed row.permission) row.resolveAllowed &&
    matchesExact (row.payload q.field) q.value

/-- None denotes schema-level rejection. An authorized search can return some []. -/
def searchExact (q : Query) (rows : List Candidate) : Option (List ProjectedRecord) :=
  if canStartSearch q.indexes q.field q.searchAllowed q.permission then
    some ((rows.filter (selectCandidate q)).map fun row =>
      discloseRecord q.fields row.payload row.permissions q.masks)
  else none

theorem selected_iff (q : Query) (row : Candidate) :
    selectCandidate q row = true ↔ Qualifies q row := by
  simp [selectCandidate, Qualifies, can_decrypt_candidate_iff, matches_exact_iff]

theorem search_rejected_iff (q : Query) (rows : List Candidate) :
    searchExact q rows = none ↔ ¬SearchEligible q.indexes q.field q.searchAllowed q.permission := by
  simp [searchExact, ← can_start_search_iff]

theorem search_exact_correct {q : Query} {rows : List Candidate} {out : List ProjectedRecord}
    (h : searchExact q rows = some out) :
    SearchEligible q.indexes q.field q.searchAllowed q.permission ∧ ResultsFor q rows out := by
  unfold searchExact at h
  split at h
  · rename_i allowed
    cases h
    refine ⟨(can_start_search_iff ..).mp allowed, ?_⟩
    induction rows with
    | nil => exact .empty
    | cons row rows ih =>
      by_cases keep : selectCandidate q row = true
      · simp only [List.filter_cons, keep, if_true, List.map_cons]
        exact .keep ((selected_iff ..).mp keep) (disclose_record_correct ..) ih
      · simp only [List.filter_cons, if_neg keep]
        exact .skip (mt (selected_iff ..).mpr keep) ih
  · contradiction

theorem returned_record_authorized {q : Query} {rows : List Candidate} {out : List ProjectedRecord}
    (h : searchExact q rows = some out) {view : ProjectedRecord} (member : view ∈ out) :
    ∃ row ∈ rows, Qualifies q row ∧
      RecordProjectionCorrect q.fields row.payload row.permissions q.masks view := by
  have correct := (search_exact_correct h).2
  clear h
  induction correct with
  | empty => contradiction
  | skip _ _ ih =>
    obtain ⟨r, hr, valid⟩ := ih member
    exact ⟨r, List.mem_cons_of_mem _ hr, valid⟩
  | keep qualifies projected _ ih =>
    rcases List.mem_cons.mp member with rfl | tail
    · exact ⟨_, List.mem_cons_self, qualifies, projected⟩
    · obtain ⟨r, hr, valid⟩ := ih tail
      exact ⟨r, List.mem_cons_of_mem _ hr, valid⟩

example : searchExact ⟨["city"], ["city"], fun _ => none, "city", [], true, some .full⟩ [] =
    some [] := rfl
example : searchExact ⟨["city"], ["city"], fun _ => none, "city", [], false, some .full⟩ [] =
    none := rfl

/-- Finding a row does not grant disclosure of the matched field. -/
example :
    let query : Query := ⟨["city"], ["city"], fun _ => none, "city", [65], true, some .full⟩
    let row : Candidate := ⟨false, true, some .full, true, fun _ => none, fun _ => .bytes [65]⟩
    searchExact query [row] = some [[("city", ⟨.denied, .unavailable, none⟩)]] := rfl

end Azukari.Search
