import Azukari.Authorization.OperationAuthorization
import Azukari.Authorization.CanResolve
import Azukari.Vault.Status

namespace Azukari.Vault

open Azukari.Authorization

variable {α : Type}

/-- A successful resolution must return the exact snapshot captured for this request.
    The snapshot includes the encrypted record and field permissions. -/
def ResolutionPermitted (status : Status) (allowed : Bool) (reader result : α) : Prop :=
  status = .active ∧ allowed = true ∧ reader = result

/-- None represents a failed lookup or authorization. Reading a field can still fail later. -/
def resolve (status : Status) (allowed : Bool) (reader : α) : Option α :=
  if status = .missing then none
  else if canResolve (status == .revoked) allowed then some reader else none

theorem resolve_correct (status : Status) (allowed : Bool) (reader result : α) :
    resolve status allowed reader = some result ↔ ResolutionPermitted status allowed reader result := by
  cases status <;> simp [ResolutionPermitted, resolve, can_resolve_iff, ResolvePermitted]

theorem resolve_eq_some_iff (status : Status) (allowed : Bool) (reader result : α) :
    resolve status allowed reader = some result ↔
      status = .active ∧ allowed = true ∧ reader = result :=
  resolve_correct status allowed reader result

theorem resolve_for_iff {ι : Type} (policy : Policy ι) (id : ι)
    (status : Status) (reader result : α) :
    resolve status (authorized policy (.resolve id)) reader = some result ↔
      status = .active ∧ OperationPermitted policy (.resolve id) ∧ reader = result := by
  rw [resolve_eq_some_iff, authorized_iff]

theorem inactive_cannot_resolve (status : Status) (h : status ≠ .active)
    (allowed : Bool) (reader : α) : resolve status allowed reader = none := by
  cases status <;> simp_all [resolve, revoked_cannot_resolve]

example : resolve .active true 7 = some 7 := rfl
example : resolve .missing true 7 = none := rfl

end Azukari.Vault
