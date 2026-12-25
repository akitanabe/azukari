import Azukari.Record.FieldValidation
import Azukari.Record.SchemaValidity

namespace Azukari.Record

/-- PHP arrays already have unique keys. Only values at those keys are observed. -/
structure FieldMap where
  keys : List String
  unique : keys.Nodup
  get : String → FieldInput

/-- Existing records may predate a field. Unknown keys and invalid values still fail. -/
def ValidPayload (fields : List String) (nullable : String → Bool) (input : FieldMap) : Prop :=
  input.keys ⊆ fields ∧ ∀ k ∈ input.keys, ValidField (nullable k) (input.get k)

def validPayload (fields : List String) (nullable : String → Bool) (input : FieldMap) : Bool :=
  let known := fields.filter input.keys.contains
  known.length == input.keys.length && known.all (fun k => validField (nullable k) (input.get k))

theorem valid_payload_iff (fields : List String) (unique : fields.Nodup)
    (nullable : String → Bool) (input : FieldMap) :
    validPayload fields nullable input = true ↔ ValidPayload fields nullable input := by
  simp only [validPayload, Bool.and_eq_true, beq_iff_eq, known_keys_iff _ _ unique,
    List.all_eq_true, List.mem_filter, List.contains_iff_mem, valid_field_iff, ValidPayload]
  constructor
  · rintro ⟨⟨_, incl⟩, valid⟩
    exact ⟨incl, fun k h => valid k ⟨incl h, h⟩⟩
  · rintro ⟨incl, valid⟩
    exact ⟨⟨input.unique, incl⟩, fun k h => valid k h.2⟩

/-- New records require every current key, including nullable fields. -/
def Normalized (fields : List String) (nullable : String → Bool) (input : FieldMap)
    (out : List (String × FieldInput)) : Prop :=
  ValidPayload fields nullable input ∧ fields ⊆ input.keys ∧
    out = fields.map (fun k => (k, input.get k))

/-- At the boundary of Schema::normalize, none represents a non-array PHP input. -/
def normalize (fields : List String) (nullable : String → Bool) :
    Option FieldMap → Option (List (String × FieldInput))
  | none => none
  | some input =>
    let known := fields.filter input.keys.contains
    if validPayload fields nullable input && known.length == fields.length then
      some (known.map (fun k => (k, input.get k)))
    else none

theorem normalize_iff (fields : List String) (unique : fields.Nodup)
    (nullable : String → Bool) (input : FieldMap) (out : List (String × FieldInput)) :
    normalize fields nullable (some input) = some out ↔ Normalized fields nullable input out := by
  have complete : (fields.filter input.keys.contains).length = fields.length ↔
      fields ⊆ input.keys := by
    simp [List.length_filter_eq_length_iff, List.subset_def]
  unfold Normalized
  simp only [normalize]
  split <;> rename_i h <;>
    simp only [Bool.and_eq_true, beq_iff_eq, valid_payload_iff _ unique, complete] at h
  · have allKeys : fields.filter input.keys.contains = fields :=
      List.filter_eq_self.mpr (fun _ hm => List.contains_iff_mem.mpr (h.2 hm))
    simp [allKeys, h.1, h.2, eq_comm]
  · rw [← and_assoc]
    simp [h]

/-- The exact keys sent to the JSON encoder satisfy the object decoder's
    field-name contract. Encoding the values is a separate issuance step. -/
theorem normalized_object_fields {name : List UInt8} {fields indexes : List String}
    (schema : ValidSchema name fields indexes) (unique : fields.Nodup)
    {nullable : String → Bool} {input : FieldMap} {out : List (String × FieldInput)}
    (accepted : normalize fields nullable (some input) = some out) :
    ObjectFields (out.map Prod.fst) := by
  rw [((normalize_iff _ unique _ _ _).mp accepted).2.2]
  simpa [List.map_map, Function.comp_def] using schema.1.2

/-- Omitting any current field blocks issuance, even if the field is nullable. -/
theorem incomplete_payload_not_issuable {fields : List String} (unique : fields.Nodup)
    (nullable : String → Bool) (input : FieldMap) {k : String} (declared : k ∈ fields)
    (missing : k ∉ input.keys) :
    normalize fields nullable (some input) = none := by
  cases h : normalize fields nullable (some input) with
  | none => rfl
  | some out =>
    have valid := (normalize_iff fields unique nullable input out).mp h
    exact (missing (valid.2.1 declared)).elim

example : normalize ["city"] (fun _ => false) (some ⟨["city"], by decide, fun _ => .bytes []⟩) =
    some [("city", .bytes [])] := by decide
example : normalize ["city"] (fun _ => true) (some ⟨[], by decide, fun _ => .nullValue⟩) =
    none := by decide
example (fields : List String) (nullable : String → Bool) :
    normalize fields nullable none = none := rfl

end Azukari.Record
