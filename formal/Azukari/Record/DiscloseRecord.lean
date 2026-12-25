import Azukari.Record.DiscloseField

namespace Azukari.Record

open Azukari.Authorization

/-- After validating the stored payload, project all current schema fields in order.
    Absent keys in an older payload are represented by StoredField.missing. -/
def RecordProjectionCorrect (fields : List String) (payload : String → StoredField)
    (permissions : String → Option Disclosure) (masks : String → Option Mask)
    (out : List (String × DisclosureValue)) : Prop :=
  out.map Prod.fst = fields ∧
  ∀ entry ∈ out, ProjectionCorrect (payload entry.1) (permissions entry.1) (masks entry.1) entry.2

def discloseRecord (fields : List String) (payload : String → StoredField)
    (permissions : String → Option Disclosure) (masks : String → Option Mask) :
    List (String × DisclosureValue) :=
  fields.map fun k => (k, discloseField (payload k) (permissions k) (masks k))

theorem disclose_record_correct (fields : List String) (payload : String → StoredField)
    (permissions : String → Option Disclosure) (masks : String → Option Mask) :
    RecordProjectionCorrect fields payload permissions masks
      (discloseRecord fields payload permissions masks) := by
  constructor
  · simp [discloseRecord, Function.comp_def]
  · intro entry h
    obtain ⟨k, _, rfl⟩ := List.mem_map.mp h
    exact disclose_field_correct _ _ _

/-- A stored value can change behind a denied field without affecting the returned record. -/
theorem denied_field_independent (fields : List String) (left right : String → StoredField)
    (permissions : String → Option Disclosure) (masks : String → Option Mask)
    (hidden : ∀ k ∈ fields, left k ≠ right k →
      effectiveDisclosure (permissions k) (masks k).isSome = .denied) :
    discloseRecord fields left permissions masks = discloseRecord fields right permissions masks := by
  apply List.map_congr_left
  intro k hk
  by_cases same : left k = right k
  · simp [same]
  · simp [denial_hides_presence_and_value _ _ _ (hidden k hk same)]

example : discloseRecord ["city", "street"] (fun _ => .bytes [65])
    (fun k => if k = "city" then some .full else none) (fun _ => none) =
    [("city", ⟨.full, .present, some [65]⟩), ("street", ⟨.denied, .unavailable, none⟩)] := by
  decide

end Azukari.Record
