import Azukari.Vault.Status

namespace Azukari.Vault

/-- Assume successful storage for permitted operations. A failed call returns none. -/
def Revocation (before : Status) (allowed : Bool) (after : Status) : Prop :=
  before ≠ .missing ∧ allowed = true ∧ after = .revoked

def revoke (status : Status) (allowed : Bool) : Option Status :=
  if status = .missing then none
  else if allowed then some .revoked else none

theorem revoke_eq_some_iff (before : Status) (allowed : Bool) (after : Status) :
    revoke before allowed = some after ↔ Revocation before allowed after := by
  cases before <;> cases allowed <;> simp [revoke, Revocation, eq_comm]

theorem repeat_revoke_still_checks_permission (allowed : Bool) :
    revoke .revoked allowed = some .revoked ↔ allowed = true := by
  simp [revoke_eq_some_iff, Revocation]

example : revoke .active true = some .revoked := rfl
example : revoke .revoked false = none := rfl

end Azukari.Vault
