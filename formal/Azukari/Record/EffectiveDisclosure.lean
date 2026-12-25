import Azukari.Authorization.Disclosure

namespace Azukari.Record

open Azukari.Authorization

/-- Permission for one field after Resolve has allowed the record. -/
def DisclosureCorrect (permission : Option Disclosure) (hasMask : Bool)
    (result : Disclosure) : Prop :=
  (result = .full ↔ permission = some .full) ∧
  (result = .masked ↔ permission = some .masked ∧ hasMask = true)

def effectiveDisclosure (permission : Option Disclosure) (hasMask : Bool) : Disclosure :=
  match permission.getD .denied with
  | .full => .full
  | .masked => if hasMask then .masked else .denied
  | .denied => .denied

theorem effective_disclosure_iff (permission : Option Disclosure) (hasMask : Bool)
    (result : Disclosure) :
    effectiveDisclosure permission hasMask = result ↔
      DisclosureCorrect permission hasMask result := by
  cases permission with
  | none => cases hasMask <;> cases result <;> unfold DisclosureCorrect <;> decide
  | some p => cases p <;> cases hasMask <;> cases result <;> unfold DisclosureCorrect <;> decide

theorem missing_mask_denies :
    effectiveDisclosure (some .masked) false = .denied := rfl

theorem unspecified_denies (hasMask : Bool) :
    effectiveDisclosure none hasMask = .denied := rfl

example : effectiveDisclosure (some .masked) true = .masked := rfl

end Azukari.Record
