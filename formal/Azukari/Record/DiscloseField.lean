import Azukari.Record.EffectiveDisclosure
import Azukari.Record.StoredField

namespace Azukari.Record

open Azukari.Authorization

inductive ValueState where
  | present
  | missing
  | unavailable
  deriving DecidableEq

structure DisclosureValue where
  disclosure : Disclosure
  state : ValueState
  value : Option (List UInt8)
  deriving DecidableEq

/-- Schema::disclose assumes a valid payload and a trusted, total mask.
    The mask's privacy properties are outside this model. -/
abbrev Mask := List UInt8 → List UInt8

def ProjectionCorrect (field : StoredField) (permission : Option Disclosure)
    (mask : Option Mask) (out : DisclosureValue) : Prop :=
  DisclosureCorrect permission mask.isSome out.disclosure ∧
  match out.disclosure with
  | .denied => out.state = .unavailable ∧ out.value = none
  | mode =>
    (out.state = if field = .missing then .missing else .present) ∧
    out.value = if mode = .full then field.value else mask.bind (fun f => field.value.map f)

def discloseField (field : StoredField) (permission : Option Disclosure)
    (mask : Option Mask) : DisclosureValue :=
  let state := match field with
    | .missing => ValueState.missing
    | _ => ValueState.present
  match effectiveDisclosure permission mask.isSome with
  | .denied => ⟨.denied, .unavailable, none⟩
  | .full => ⟨.full, state, field.value⟩
  | .masked => ⟨.masked, state, field.value.bind (fun v => mask.map (fun f => f v))⟩

theorem disclose_field_correct (field : StoredField) (permission : Option Disclosure)
    (mask : Option Mask) :
    ProjectionCorrect field permission mask (discloseField field permission mask) := by
  unfold ProjectionCorrect
  rw [← effective_disclosure_iff]
  unfold discloseField
  cases effectiveDisclosure permission mask.isSome <;> cases field <;>
    simp [StoredField.value]
  cases mask <;> rfl

theorem denial_hides_presence_and_value (field : StoredField)
    (permission : Option Disclosure) (mask : Option Mask)
    (h : effectiveDisclosure permission mask.isSome = .denied) :
    discloseField field permission mask = ⟨.denied, .unavailable, none⟩ := by
  simp [discloseField, h]

example : discloseField .nullValue (some .full) none = ⟨.full, .present, none⟩ := rfl
example : discloseField .missing (some .full) none = ⟨.full, .missing, none⟩ := rfl
example : discloseField (.bytes [65]) (some .masked) none = ⟨.denied, .unavailable, none⟩ := rfl

end Azukari.Record
