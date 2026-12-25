import Azukari.Search.SearchExact

namespace Azukari.Search

open Azukari.Authorization

/-- Events for one candidate in VaultSearch::find. Each event marks entry
    into that call, including calls that throw. The schema check runs once
    before the loop. Both policy answers refer to this ID and context. -/
inductive Event where
  | rowSearch | resolve | decrypt | compareField | disclose
  deriving DecidableEq

/-- External failures are observed only when the operation is reached.
    Decryption includes format checking and decoding the payload. -/
structure Calls where
  searchOK : Bool := true
  resolveOK : Bool := true
  decryptOK : Bool := true
  discloseOK : Bool := true

abbrev Visit := List Event × Option Bool

def SafeVisit (r : Candidate) (events : List Event) : Prop :=
  Event.decrypt ∈ events →
    Eligible r.revoked (SearchPermitted r.searchAllowed r.permission) r.resolveAllowed ∧
    ∃ tail, events = [.rowSearch, .resolve, .decrypt] ++ tail

private def enter (e : Event) (next : Visit) : Visit := (e :: next.1, next.2)

/-- None aborts the entire search, false skips the row, true emits the view. -/
def inspect (q : Query) (r : Candidate) (calls : Calls) : Visit :=
  if r.revoked then ([], some false) else
  enter .rowSearch <|
    if !calls.searchOK then ([], none)
    else if !canSearch r.searchAllowed r.permission then ([], some false) else
    enter .resolve <|
      if !calls.resolveOK then ([], none)
      else if !r.resolveAllowed then ([], some false) else
      enter .decrypt <|
        if !calls.decryptOK then ([], none) else
        enter .compareField <|
          if !matchesExact (r.payload q.field) q.value then ([], some false) else
          enter .disclose ([], if calls.discloseOK then some true else none)

theorem decrypt_after_grants (q : Query) (r : Candidate) (calls : Calls) :
    SafeVisit r (inspect q r calls).1 := by
  simp only [SafeVisit, Eligible, ← can_search_iff, inspect]
  repeat' split
  all_goals simp_all [enter]

theorem decrypt_attempted_iff (q : Query) (r : Candidate) (calls : Calls) :
    Event.decrypt ∈ (inspect q r calls).1 ↔
      calls.searchOK = true ∧ calls.resolveOK = true ∧
      Eligible r.revoked (SearchPermitted r.searchAllowed r.permission) r.resolveAllowed := by
  simp only [Eligible, ← can_search_iff, inspect]
  repeat' split
  all_goals simp_all [enter]

theorem comparison_order (q : Query) (r : Candidate) (calls : Calls) :
    let events := (inspect q r calls).1
    (Event.compareField ∈ events ↔ Event.decrypt ∈ events ∧ calls.decryptOK = true) ∧
    (Event.disclose ∈ events ↔ Event.compareField ∈ events ∧ ExactMatch (r.payload q.field) q.value) := by
  simp only [← matches_exact_iff, inspect]
  repeat' split
  all_goals simp_all [enter]

theorem disclosure_after_match (q : Query) (r : Candidate) (calls : Calls)
    (reached : Event.disclose ∈ (inspect q r calls).1) :
    Qualifies q r ∧ calls.decryptOK = true ∧
    (inspect q r calls).1 = [.rowSearch, .resolve, .decrypt, .compareField, .disclose] := by
  simp only [Qualifies, Eligible, ← can_search_iff, ← matches_exact_iff, inspect] at *
  repeat' split at reached
  all_goals simp_all [enter]

/-- Forgetting the trace on successful external calls recovers the selection
    predicate used in the existing exact search proof. -/
theorem inspect_refines_selection (q : Query) (r : Candidate) :
    (inspect q r {}).2 = some (selectCandidate q r) := by
  simp [inspect, selectCandidate, canDecryptCandidate]
  repeat' split
  all_goals simp_all [enter]

/-- A skipped call cannot turn a rejection or non-match into an exception. -/
def CallsSucceed (q : Query) (r : Candidate) (c : Calls) : Prop :=
  (r.revoked = false → c.searchOK = true) ∧
  (r.revoked = false → SearchPermitted r.searchAllowed r.permission → c.resolveOK = true) ∧
  (Eligible r.revoked (SearchPermitted r.searchAllowed r.permission) r.resolveAllowed →
    c.decryptOK = true) ∧
  (Qualifies q r → c.discloseOK = true)

theorem visit_result_iff (q : Query) (r : Candidate) (c : Calls) (keep : Bool) :
    (inspect q r c).2 = some keep ↔ CallsSucceed q r c ∧ selectCandidate q r = keep := by
  simp only [CallsSucceed, Qualifies, Eligible, ← can_search_iff, ← matches_exact_iff, inspect]
  repeat' split
  all_goals simp_all [enter, selectCandidate, canDecryptCandidate]

private def query : Query := ⟨["f"], ["f"], fun _ => none, "f", [], true, some .full⟩
private def row : Candidate := ⟨false, true, some .full, true, fun _ => none, fun _ => .bytes []⟩

example : inspect query row {} =
    ([.rowSearch, .resolve, .decrypt, .compareField, .disclose], some true) := rfl
example : inspect query { row with resolveAllowed := false } { decryptOK := false } =
    ([.rowSearch, .resolve], some false) := rfl
example : inspect query row { decryptOK := false } =
    ([.rowSearch, .resolve, .decrypt], none) := rfl

end Azukari.Search
