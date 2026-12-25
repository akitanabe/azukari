import Azukari.Search.SearchFailure
import Azukari.Vault.TokenLookup

namespace Azukari.Search

open Azukari.Authorization Azukari.Record Azukari.Vault

/-- VaultSearch::find on one stable snapshot. Assume successful operations as in
    SearchExact, the store's unique ID and (tag, ID) constraints, and the same
    ID ordering as the database. The tag function fixes the schema and index key. -/
structure IndexedQuery where
  schema : List UInt8
  query : Query
  tag : String → List UInt8 → String
  grants : String → RowGrants

namespace IndexedQuery

abbrev Row := TokenEntry String

variable (s : IndexedQuery)

/-- Required matches depend on the record, never on its tags or token key version. -/
def Expected (r : Row) : Prop :=
  r.schema = s.schema ∧ r.stored.status = .active ∧
  SearchPermitted (s.grants r.id).searchAllowed (s.grants r.id).permission ∧
  (s.grants r.id).resolveAllowed = true ∧ ExactMatch (r.payload s.query.field) s.query.value

/-- All indexed strings are covered. Extra tags and collisions are permitted. -/
def Indexed (r : Row) : Prop :=
  r.schema = s.schema → r.stored.status = .active →
  ∀ f ∈ s.query.indexes, ∀ v, r.payload f = .bytes v → s.tag f v ∈ r.stored.rows.tags

theorem issued_indexed (w : IndexWrite String) (id version : String) (ok : w.persisted.2 = true)
    (indexes : w.indexes = s.query.indexes) (key : w.tag = s.tag) :
    s.Indexed ⟨id, w.schema, version, w.initialToken, w.payload⟩ := by
  intro _ _ f member v value
  have configured : f ∈ w.indexes := indexes ▸ member
  rw [← key]
  exact (w.stored_tag_iff _).mpr
    ⟨ok, f, configured, v, (w.committed_value ok (w.valid.2.2 configured) v).mp value, rfl⟩

private def byId (a b : Row) : Bool := decide (a.id ≤ b.id)

/-- PdoRecordLookup::candidates joins active rows and orders them by internal ID. -/
def candidates (db : List Row) : List Row :=
  (db.filter fun r => r.schema == s.schema && r.stored.status == .active &&
    r.stored.rows.tags.contains (s.tag s.query.field s.query.value)).mergeSort byId

def candidate (r : Row) : Candidate :=
  let g := s.grants r.id
  ⟨false, g.searchAllowed, g.permission, g.resolveAllowed, g.permissions, r.payload⟩

/-- Retain the internal identities until the final projection. -/
def hits (db : List Row) : List Row :=
  (s.candidates db).filter (selectCandidate s.query ∘ s.candidate)

theorem hit_iff (db : List Row) (r : Row) :
    r ∈ s.hits db ↔ r ∈ db ∧ s.Expected r ∧
      s.tag s.query.field s.query.value ∈ r.stored.rows.tags := by
  simp [hits, candidates, selected_iff, Qualifies, Eligible, candidate, Expected,
    and_assoc, and_left_comm, and_comm]

theorem ids_ordered (db : List Row) : ((s.hits db).map TokenEntry.id).Pairwise (· ≤ ·) := by
  apply List.pairwise_map.mpr
  apply List.Pairwise.filter
  have trans : ∀ a b c, byId a b → byId b c → byId a c := by
    simp only [byId, decide_eq_true_eq]
    exact fun _ _ _ => String.le_trans
  have total : ∀ a b, (byId a b || byId b a) = true := by
    simp [byId, String.le_total]
  exact (List.sorted_mergeSort trans total _).imp fun h => of_decide_eq_true h

theorem ids_unique (db : List Row) (unique : (db.map TokenEntry.id).Nodup) :
    ((s.hits db).map TokenEntry.id).Nodup := by
  apply (List.filter_sublist.map TokenEntry.id).nodup
  unfold candidates
  apply ((List.mergeSort_perm _ _).symm.map TokenEntry.id).nodup
  exact (List.filter_sublist.map TokenEntry.id).nodup unique

/-- Exactly one Resolve projection per expected ID, including when different
    IDs have identical projections. The public list does not expose IDs. -/
def CompleteResult (db : List Row) (out : List ProjectedRecord) : Prop :=
  ∃ rows : List Row, (∀ r, r ∈ rows ↔ r ∈ db ∧ s.Expected r) ∧
    (rows.map TokenEntry.id).Pairwise (· ≤ ·) ∧ (rows.map TokenEntry.id).Nodup ∧
    out = rows.map fun r =>
      discloseRecord s.query.fields r.payload (s.grants r.id).permissions s.query.masks

theorem search_complete (db : List Row) (unique : (db.map TokenEntry.id).Nodup)
    (complete : ∀ r ∈ db, s.Indexed r)
    (allowed : SearchEligible s.query.indexes s.query.field s.query.searchAllowed s.query.permission) :
    ∃ out, s.CompleteResult db out ∧
      searchExact s.query ((s.candidates db).map s.candidate) = some out := by
  refine ⟨_, ⟨s.hits db, ?_, s.ids_ordered db, s.ids_unique db unique, rfl⟩, ?_⟩
  · intro r
    rw [hit_iff]
    constructor
    · exact fun h => ⟨h.1, h.2.1⟩
    · rintro ⟨member, expected⟩
      refine ⟨member, expected, ?_⟩
      obtain ⟨same, active, _, _, exactValue⟩ := expected
      exact complete r member same active _ allowed.1 _ exactValue
  · simp [searchExact, (can_start_search_iff ..).mpr allowed, List.filter_map,
      List.map_map, hits, Function.comp_def, candidate]

/-- Any successful public call on this snapshot yields the complete list.
    External failures are handled by runSearch and cannot yield a partial list. -/
theorem successful_search_complete (db : List Row) (unique : (db.map TokenEntry.id).Nodup)
    (complete : ∀ r ∈ db, s.Indexed r) (calls : SearchCalls) (attempts : Attempts)
    (source : attempts.map Prod.fst = (s.candidates db).map s.candidate)
    (out : List ProjectedRecord) (ok : runSearch s.query calls attempts = some out) :
    s.CompleteResult db out := by
  obtain ⟨ready, result⟩ := (run_search_iff ..).mp ok
  obtain ⟨expected, correct, found⟩ := s.search_complete db unique complete ready.2.2.1
  rw [source, found] at result
  exact (Option.some.inj result) ▸ correct

private def sample : IndexedQuery :=
  ⟨[97], ⟨["city"], ["city"], fun _ => none, "city", [65], true, some .full⟩,
    fun _ _ => "tag", fun _ => ⟨true, some .full, true, fun _ => none⟩⟩

private def entry (id version : String) (v : UInt8) : Row :=
  ⟨id, [97], version, ⟨Storage.storedRows ["tag"], none⟩, fun _ => .bytes [v]⟩

private def snapshot := [entry "c" "v2" 65, entry "b" "v2" 66, entry "a" "v1" 65]

example : (snapshot.map TokenEntry.id).Nodup ∧ ∀ r ∈ snapshot, sample.Indexed r := by
  refine ⟨by decide, ?_⟩
  intro r member
  simp [snapshot] at member
  rcases member with rfl | rfl | rfl <;> intro _ _ _ _ _ _ <;> exact List.mem_cons_self

/-- The middle ID has a colliding tag. Both matching versions survive. -/
example : (sample.hits snapshot).map TokenEntry.id = ["a", "c"] := by
  simp [hits, candidates, snapshot, entry, sample, StoredToken.status, Storage.storedRows,
    List.mergeSort, List.merge, byId]
  rfl

/-- An active match with a missing tag shows why completeness needs Indexed. -/
example :
    let r := { entry "a" "v1" 65 with stored := ⟨Storage.storedRows [], none⟩ }
    sample.Expected r ∧ r ∉ sample.hits [r] := by
  dsimp only
  simp [hit_iff, Expected, sample, entry, StoredToken.status, Storage.storedRows,
    SearchPermitted, ExactMatch]

end IndexedQuery
end Azukari.Search
