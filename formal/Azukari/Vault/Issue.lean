import Azukari.Authorization.OperationAuthorization
import Azukari.Record.Normalize
import Azukari.Storage.StorageConsistency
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

open Azukari.Record Azukari.Storage

/-- Conditions checked before reserving an attempt. Assume a fresh token, available
    keys, and successful external calls apart from encoding and the modeled writes. -/
structure IssueInput (ι : Type) where
  inTransaction : Bool
  policy : Policy ι
  fields : List String
  unique : fields.Nodup
  nullable : String → Bool
  input : FieldMap
  encoded : Bool

variable {ι : Type}

def ReadyToReserve (req : IssueInput ι) : Prop :=
  MayEnter req.inTransaction ∧ OperationPermitted req.policy .issue ∧
  (∃ out, Normalized req.fields req.nullable req.input out) ∧ req.encoded = true

def readyToReserve (req : IssueInput ι) : Bool :=
  !req.inTransaction && authorized req.policy .issue &&
    (normalize req.fields req.nullable (some req.input)).isSome && req.encoded

theorem ready_to_reserve_iff (req : IssueInput ι) :
    readyToReserve req = true ↔ ReadyToReserve req := by
  simp [readyToReserve, ReadyToReserve, MayEnter, authorized_iff, Option.isSome_iff_exists,
    normalize_iff _ req.unique, and_assoc]

/-- The result describes one fresh identity and its key's usage, with n successful
    writes available for the token, payload, and supplied index entries. -/
def persistIssue (req : IssueInput ι) (key : String) (tags : List String) (n : Nat)
    (usage : Usage) : Usage × Rows × Bool :=
  if readyToReserve req then reserveAndInsert key tags n usage
  else (usage, emptyRows, false)

theorem rejected_before_reservation (req : IssueInput ι) (key : String) (tags : List String)
    (n : Nat) (usage : Usage) (rejected : ¬ReadyToReserve req) :
    persistIssue req key tags n usage = (usage, emptyRows, false) := by
  simp [persistIssue, ready_to_reserve_iff, rejected]

theorem issue_effects (req : IssueInput ι) (key : String) (tags : List String) (n : Nat)
    (usage : Usage) :
    let result := persistIssue req key tags n usage
    let charged := ReadyToReserve req ∧ usage key < attemptLimit
    (result.1 key = usage key + 1 ↔ charged) ∧
    Atomic emptyRows (storedRows tags) (charged ∧ tags.length + 2 ≤ n) result.2 := by
  by_cases ready : ReadyToReserve req
  · by_cases available : usage key < attemptLimit
    · have accepted := (reservation_correct usage key).1.mpr available
      have count := (reservation_correct usage key).2.1
      simp only [persistIssue, (ready_to_reserve_iff req).mpr ready, if_true,
        reserveAndInsert, accepted, count, ready, available, true_and]
      exact insert_atomic tags n
    · simp [persistIssue, ready_to_reserve_iff, ready, available,
        exhausted_blocks_insert usage key tags n (Nat.le_of_not_lt available), Atomic]
  · simp [rejected_before_reservation req key tags n usage ready, ready, Atomic]

/-- Relate the abstract lifecycle transition to the committed writes. -/
theorem issued_active_iff (req : IssueInput ι) (key : String) (tags : List String)
    (n : Nat) (usage : Usage) :
    let valid := (normalize req.fields req.nullable (some req.input)).isSome && req.encoded
    let persisted := (persistIssue req key tags n usage).2.2
    issue req.policy valid persisted = some .active ↔
      ReadyToReserve req ∧ usage key < attemptLimit ∧ tags.length + 2 ≤ n := by
  have committed := (issue_effects req key tags n usage).2.1
  simp only [issue_eq_some_iff, Issued, committed, Bool.and_eq_true,
    Option.isSome_iff_exists, normalize_iff _ req.unique]
  constructor
  · rintro ⟨_, _, ⟨⟨ready, limit⟩, writes⟩, _⟩
    exact ⟨ready, limit, writes⟩
  · rintro ⟨ready, limit, writes⟩
    exact ⟨ready.2.1, ready.2.2, ⟨⟨ready, limit⟩, writes⟩, trivial⟩

end Azukari.Vault
