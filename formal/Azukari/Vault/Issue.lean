import Azukari.Authorization.OperationAuthorization
import Azukari.Vault.Status

namespace Azukari.Vault

open Azukari.Authorization

/-- Track a fresh token. Input acceptance includes normalization and encoding.
    Persistence means a successful write including all configured index entries.
    Failures can still consume an encryption attempt, which is outside this state. -/
def Issued {ι : Type} (p : Policy ι) (valid persisted : Bool) (status : Status) : Prop :=
  OperationPermitted p .issue ∧ valid = true ∧ persisted = true ∧ status = .active

def issue {ι : Type} (p : Policy ι) (valid persisted : Bool) : Option Status :=
  if !authorized p .issue then none
  else if valid && persisted then some .active else none

theorem issue_eq_some_iff {ι : Type} (p : Policy ι) (valid persisted : Bool) (status : Status) :
    issue p valid persisted = some status ↔ Issued p valid persisted status := by
  unfold Issued
  rw [← authorized_iff]
  unfold issue
  cases authorized p .issue <;> cases valid <;> cases persisted <;> simp [eq_comm]

theorem failed_issue_leaves_no_record {ι : Type} (p : Policy ι) (valid persisted : Bool)
    (failed : ¬ (OperationPermitted p .issue ∧ valid = true ∧ persisted = true)) :
    (issue p valid persisted).getD .missing = .missing := by
  cases h : issue p valid persisted with
  | none => rfl
  | some status =>
    obtain ⟨permitted, input, written, _⟩ := (issue_eq_some_iff ..).mp h
    exact (failed ⟨permitted, input, written⟩).elim

example : issue (ι := Nat) (fun _ _ => true) true true = some .active := rfl
example : issue (ι := Nat) (fun _ _ => true) true false = none := rfl

end Azukari.Vault
