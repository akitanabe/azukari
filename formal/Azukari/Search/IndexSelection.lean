import Azukari.Record.SchemaValidity
import Azukari.Record.StoredField

namespace Azukari.Search

open Azukari.Record

/-- Inputs to tag generation in BlindIndex::tags. Vault::issue supplies a normalized
    payload with all fields present. A null field contributes no entry. -/
def Indexable (indexes : List String) (payload : String → StoredField)
    (field : String) (value : List UInt8) : Prop :=
  field ∈ indexes ∧ payload field = .bytes value

def indexEntries (indexes : List String) (payload : String → StoredField) :
    List (String × List UInt8) :=
  indexes.filterMap fun field => (payload field).value.map (field, ·)

theorem index_entry_iff (indexes : List String) (payload : String → StoredField)
    (field : String) (value : List UInt8) :
    (field, value) ∈ indexEntries indexes payload ↔ Indexable indexes payload field value := by
  simp [indexEntries, List.mem_filterMap, Indexable]
  cases payload field <;> simp [StoredField.value]

theorem indexed_fields (indexes : List String) (payload : String → StoredField) :
    (indexEntries indexes payload).map Prod.fst =
      indexes.filter (fun k => (payload k).value.isSome) := by
  induction indexes with
  | nil => rfl
  | cons k ks ih =>
    unfold indexEntries at *
    rw [List.filterMap_cons, List.filter_cons]
    cases (payload k).value <;> simp [ih]

theorem no_duplicate_index_fields {name : List UInt8} {fields indexes : List String}
    (valid : ValidSchema name fields indexes) (payload : String → StoredField) :
    ((indexEntries indexes payload).map Prod.fst).Nodup := by
  rw [indexed_fields]
  exact valid.2.1.sublist List.filter_sublist

theorem null_omitted (indexes : List String) {payload : String → StoredField}
    {field : String} (h : payload field = .nullValue) (value : List UInt8) :
    (field, value) ∉ indexEntries indexes payload := by
  simp [index_entry_iff, Indexable, h]

example : indexEntries ["city"] (fun _ => .bytes []) = [("city", [])] := rfl
example : indexEntries ["city"] (fun _ => .nullValue) = [] := rfl

end Azukari.Search
