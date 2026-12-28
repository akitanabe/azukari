import Azukari.Authorization.RequestConsistency
import Azukari.Search.SearchCompleteness

namespace Azukari.Search.AuthorizedSearch

open Azukari.Authorization Azukari.Authorization.RequestConsistency Azukari.Record Azukari.Vault

/-!
VaultSearch::search on the snapshot and complete indexes of SearchCompleteness.
Each ID occurs at most once. The authorizer supplies the decisions observed
at the relevant calls. Search and Resolve have distinct request shapes.
Failures are external outcomes and need only succeed for calls reached.
-/

abbrev Row := IndexedQuery.Row

variable {α : Type} (s : Scope α) (p : Authorizer α String) (q : Query)
  (tag : String → List UInt8 → String)

/-- Required membership depends only on the scoped requests and stored data. -/
def AuthorizedMatch (r : Row) : Prop :=
  r.schema = s.schema ∧ r.stored.status = .active ∧
  FullSearch s p q.field (some r.id) ∧
  (p ⟨s.context, .vault .resolve, s.schema, some r.id, s.fields⟩).allowed = true ∧
  r.payload q.field = .bytes q.value

def Result (db : List Row) (out : List ProjectedRecord) : Prop :=
  q.field ∈ q.indexes ∧ FullSearch s p q.field none ∧
  ∃ rows : List Row, (∀ r, r ∈ rows ↔ r ∈ db ∧ AuthorizedMatch s p q r) ∧
    (rows.map TokenEntry.id).Pairwise (· ≤ ·) ∧ (rows.map TokenEntry.id).Nodup ∧
    out = rows.map fun r =>
      let d := p ⟨s.context, .vault .resolve, s.schema, some r.id, s.fields⟩
      discloseRecord s.fields r.payload d.fields q.masks

/-- Fill the store query from the same scope as the policy calls. The original
    query supplies the search field, bytes, indexes and masks only. -/
def indexed : IndexedQuery :=
  ⟨s.schema, bindQuery s p q, tag, fun id =>
    let find := searchDecision s p q.field (some id)
    let read := p (vaultRequest s .resolve (some id))
    ⟨find.allowed, find.fields q.field, read.allowed, read.fields⟩⟩

theorem expected_iff (r : Row) :
    (indexed s p q tag).Expected r ↔ AuthorizedMatch s p q r := by
  rfl

/-- Every candidate in the store's actual order uses that row's ID, payload,
    and permissions. The indexed query can omit the revocation check because
    its source already excludes inactive rows. -/
theorem same_candidate (db : List Row) (r : Row)
    (member : r ∈ (indexed s p q tag).candidates db) :
    bindCandidate s p q r = (indexed s p q tag).candidate r := by
  simp [IndexedQuery.candidates] at member
  have active : r.stored.status = .active := member.2.1.2
  simp [bindCandidate, active, IndexedQuery.candidate, indexed, bindQuery]

def attempts (db : List Row) (calls : String → Calls) : Attempts :=
  ((indexed s p q tag).candidates db).map fun r => (bindCandidate s p q r, calls r.id)

theorem successful_search (db : List Row) (unique : (db.map TokenEntry.id).Nodup)
    (complete : ∀ r ∈ db, (indexed s p q tag).Indexed r)
    (start : SearchCalls) (calls : String → Calls) (out : List ProjectedRecord)
    (ok : runSearch (bindQuery s p q) start (attempts s p q tag db calls) = some out) :
    Result s p q db out := by
  have source : (attempts s p q tag db calls).map Prod.fst =
      ((indexed s p q tag).candidates db).map (indexed s p q tag).candidate := by
    rw [attempts, List.map_map]
    exact List.map_congr_left (same_candidate s p q tag db)
  have schema := ((run_search_iff ..).mp ok).1.2.2.1
  have result := (indexed s p q tag).successful_search_complete db unique complete
    start _ source out ok
  exact ⟨schema.1, schema.2, result⟩

private def scope : Scope Nat := ⟨7, [97], ["city", "building"]⟩
private def query : Query := ⟨[], ["city"], fun _ => none, "city", [65], false, none⟩
private def grants : Authorizer Nat String := fun a =>
  if a.operation == .search then
    ⟨a.context == 7 && a.vaultId != some "b", fun _ => some .full⟩
  else ⟨a.vaultId != some "c", fun f => if f == "building" then some .full else none⟩
private def row (id : String) : Row :=
  ⟨id, [97], "v1", ⟨Storage.storedRows ["tag"], none⟩, fun _ => .bytes [65]⟩

example : AuthorizedMatch scope grants query (row "a") := by
  exact ⟨rfl, rfl, ⟨rfl, rfl⟩, rfl, rfl⟩
example : (bindCandidate scope grants query (row "a")).permissions "city" = none := rfl
example : selectCandidate (bindQuery scope grants query) (bindCandidate scope grants query (row "b")) =
    false := rfl
example : selectCandidate (bindQuery scope grants query) (bindCandidate scope grants query (row "c")) =
    false := rfl
#guard ((indexed scope grants query (fun _ _ => "tag")).hits
  [row "d", row "b", row "a", row "c"]).map TokenEntry.id == ["a", "d"]

end Azukari.Search.AuthorizedSearch
