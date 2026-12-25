namespace Azukari.Authorization

/-- Vault operations only. VaultSearch has a separate authorization path. -/
inductive Operation where
  | issue
  | resolve
  | revoke
  | erase
  deriving DecidableEq

/-- Public calls that reach Vault::authorize, after token lookup where required. -/
inductive Request (ι : Type) where
  | issue
  | resolve (id : ι)
  | revoke (id : ι)
  | erase (id : ι)

variable {ι : Type}

/-- Policy outcomes for a fixed context, schema and field set at the instant of a call. -/
abbrev Policy (ι : Type) := Operation → Option ι → Bool

def OperationPermitted (p : Policy ι) : Request ι → Prop
  | .issue => p .issue none = true
  | .resolve id => p .resolve (some id) = true
  | .revoke id => p .revoke (some id) = true
  | .erase id => p .erase (some id) = true

def Request.operation : Request ι → Operation
  | .issue => .issue
  | .resolve _ => .resolve
  | .revoke _ => .revoke
  | .erase _ => .erase

def Request.vaultId : Request ι → Option ι
  | .issue => none
  | .resolve id | .revoke id | .erase id => some id

def authorized (p : Policy ι) (r : Request ι) : Bool :=
  p r.operation r.vaultId

theorem authorized_iff (p : Policy ι) (r : Request ι) :
    authorized p r = true ↔ OperationPermitted p r := by
  cases r <;> rfl

theorem other_grants_irrelevant (p q : Policy ι) (r : Request ι)
    (same : p r.operation r.vaultId = q r.operation r.vaultId) :
    OperationPermitted p r ↔ OperationPermitted q r := by
  rw [← authorized_iff, ← authorized_iff]
  unfold authorized
  rw [same]

example : authorized (fun op _ => op == .resolve) (.resolve 1) = true := rfl
example : authorized (fun op _ => op == .resolve) (.revoke 1) = false := rfl

end Azukari.Authorization
