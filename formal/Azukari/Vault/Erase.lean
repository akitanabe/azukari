import Azukari.Vault.Status

namespace Azukari.Vault

/-- Successful erasure removes the token from active lookup, even after revocation.
    The store commits atomically. None represents an unsuccessful call. -/
def Erasure (before : Status) (allowed : Bool) (after : Status) : Prop :=
  (before = .active ∨ before = .revoked) ∧ allowed = true ∧ after = .missing

def erase (status : Status) (allowed : Bool) : Option Status :=
  if status = .missing then none
  else if allowed then some .missing else none

theorem erase_eq_some_iff (before : Status) (allowed : Bool) (after : Status) :
    erase before allowed = some after ↔ Erasure before allowed after := by
  cases before <;> cases allowed <;> simp [erase, Erasure, eq_comm]

theorem repeated_erase_fails (allowed : Bool) : erase .missing allowed = none := rfl

example : erase .revoked true = some .missing := rfl
example : erase .active false = none := rfl

end Azukari.Vault
