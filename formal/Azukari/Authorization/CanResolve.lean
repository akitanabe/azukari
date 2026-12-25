namespace Azukari.Authorization

/-- For a row found by token, field permissions affect the returned reader, not this gate. -/
def ResolvePermitted (revoked allowed : Bool) : Prop :=
  revoked = false ∧ allowed = true

def canResolve (revoked allowed : Bool) : Bool :=
  if revoked then false else allowed

theorem can_resolve_iff (revoked allowed : Bool) :
    canResolve revoked allowed = true ↔ ResolvePermitted revoked allowed := by
  cases revoked <;> simp [canResolve, ResolvePermitted]

theorem revoked_cannot_resolve (allowed : Bool) :
    canResolve true allowed = false := rfl

example : canResolve false true = true := rfl
example : canResolve false false = false := rfl

end Azukari.Authorization
