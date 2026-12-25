import Azukari.Vault.Issue
import Azukari.Vault.Resolve
import Azukari.Vault.Revoke
import Azukari.Vault.Erase

namespace Azukari.Vault

open Azukari.Authorization

/-!
Track one issued token through a sequence of mutations. Each attempt has its own policy
outcomes. Reads do not change the stored status. A new issuance gets a fresh identity.
Assume serialized calls and a store that commits successful operations atomically.
-/

inductive Mutation where
  | revoke
  | erase

variable {ι α : Type}

def Mutation.request (id : ι) : Mutation → Request ι
  | .revoke => .revoke id
  | .erase => .erase id

def step (id : ι) (status : Status) (attempt : Mutation × Policy ι) : Status :=
  let allowed := authorized attempt.2 (attempt.1.request id)
  let result := match attempt.1 with
    | .revoke => revoke status allowed
    | .erase => erase status allowed
  result.getD status

def run (id : ι) (status : Status) (attempts : List (Mutation × Policy ι)) : Status :=
  attempts.foldl (step id) status

theorem denied_preserves_status (id : ι) (status : Status) (action : Mutation) (p : Policy ι)
    (denied : ¬ OperationPermitted p (action.request id)) :
    step id status (action, p) = status := by
  rw [← authorized_iff] at denied
  cases action <;> cases status <;> simp_all [step, revoke, erase]

theorem erased_stays_missing (id : ι) (attempts : List (Mutation × Policy ι)) :
    run id .missing attempts = .missing := by
  induction attempts with
  | nil => rfl
  | cons head tail ih =>
    obtain ⟨action, policy⟩ := head
    cases action <;> exact ih

theorem inactive_stays_inactive (id : ι) (status : Status) (inactive : status ≠ .active)
    (attempts : List (Mutation × Policy ι)) : run id status attempts ≠ .active := by
  induction attempts generalizing status with
  | nil => exact inactive
  | cons head tail ih =>
    change run id (step id status head) tail ≠ .active
    apply ih
    obtain ⟨action, policy⟩ := head
    cases action <;> cases status <;> simp_all [step, revoke, erase] <;> split <;> decide

/-- Revocation prevents every subsequent resolution, including with a new grant.
    This concerns future lookups only. It does not recall previously returned readers. -/
theorem no_resolve_after_revoke (id : ι) (p : Policy ι) (granted : OperationPermitted p (.revoke id))
    (later : List (Mutation × Policy ι)) (allowed : Bool) (reader : α) :
    resolve (run id .active ((.revoke, p) :: later)) allowed reader = none := by
  change resolve (run id (step id .active (.revoke, p)) later) _ _ = _
  apply inactive_cannot_resolve
  apply inactive_stays_inactive
  rw [← authorized_iff] at granted
  simp [step, Mutation.request, revoke, granted]

theorem no_resolve_after_erase (id : ι) (p : Policy ι) (granted : OperationPermitted p (.erase id))
    (status : Status) (later : List (Mutation × Policy ι)) (allowed : Bool) (reader : α) :
    resolve (run id status ((.erase, p) :: later)) allowed reader = none := by
  change resolve (run id (step id status (.erase, p)) later) _ _ = _
  have gone : step id status (.erase, p) = .missing := by
    rw [← authorized_iff] at granted
    cases status <;> simp [step, Mutation.request, erase, granted]
  rw [gone, erased_stays_missing]
  rfl

theorem newly_issued_resolves (p : Policy ι) (status : Status) (valid persisted : Bool)
    (issued : issue p valid persisted = some status) (reader : α) :
    resolve status true reader = some reader := by
  obtain ⟨_, _, _, active⟩ := (issue_eq_some_iff ..).mp issued
  exact (resolve_eq_some_iff ..).mpr ⟨active, rfl, rfl⟩

end Azukari.Vault
