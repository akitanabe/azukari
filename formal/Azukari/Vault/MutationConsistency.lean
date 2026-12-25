import Azukari.Vault.Lifecycle
import Azukari.Storage.StorageConsistency

namespace Azukari.Vault

open Azukari.Authorization Azukari.Storage

/-!
One record after the caller transaction guard. Assume a stable lookup, an atomic
transaction, and the tag cleanup contract of eraseRows. A stamp stands for a
revocation timestamp. The only observable property of a stamp here is equality.
-/

structure StoredToken where
  rows : Rows
  revokedAt : Option Nat
  deriving DecidableEq

def StoredToken.status (s : StoredToken) : Status :=
  if s.rows.token && s.rows.payload then
    if s.revokedAt.isSome then .revoked else .active
  else .missing

def Mutation.requiredWrites : Mutation → Nat
  | .revoke => 1
  | .erase => 2

variable {ι : Type}

/-- A successful revoke changes only a previously absent timestamp. An erase
    removes all rows. Unsuccessful operations leave the entire record intact. -/
def MutationCorrect (id : ι) (before : StoredToken) (action : Mutation) (p : Policy ι)
    (stamp writes : Nat) (result : StoredToken × Bool) : Prop :=
  (result.2 = true ↔ before.status ≠ .missing ∧ OperationPermitted p (action.request id) ∧
    action.requiredWrites ≤ writes) ∧
  (result.2 = false → result.1 = before) ∧
  (result.2 = true → result.1.status = step id before.status (action, p) ∧
    match action with
    | .revoke => result.1 = { before with revokedAt := some (before.revokedAt.getD stamp) }
    | .erase => result.1 = ⟨emptyRows, none⟩)

/-- Vault::revoke and Vault::erase with the PDO writes that can finish before a failure.
    A repeated revoke executes a guarded UPDATE even when no row needs changing. -/
def mutate (id : ι) (before : StoredToken) (action : Mutation) (p : Policy ι)
    (stamp writes : Nat) : StoredToken × Bool :=
  if before.status = .missing then (before, false)
  else if authorized p (action.request id) then
    match action with
    | .revoke =>
      if writes = 0 then (before, false)
      else if before.revokedAt.isSome then (before, true)
      else ({ before with revokedAt := some stamp }, true)
    | .erase =>
      let (rows, ok) := eraseRows before.rows writes
      (⟨rows, if ok then none else before.revokedAt⟩, ok)
  else (before, false)

theorem mutation_consistent (id : ι) (before : StoredToken) (action : Mutation) (p : Policy ι)
    (stamp writes : Nat) :
    MutationCorrect id before action p stamp writes (mutate id before action p stamp writes) := by
  unfold MutationCorrect
  rw [← authorized_iff]
  by_cases missing : before.status = .missing
  · simp [mutate, missing]
  cases grant : authorized p (action.request id) with
  | false => simp [mutate, missing, grant, Mutation.requiredWrites]
  | true =>
    have found : (before.rows.token && before.rows.payload) = true := by
      by_cases h : (before.rows.token && before.rows.payload) = true
      · exact h
      · simp [StoredToken.status, h] at missing
    cases action with
    | revoke =>
      cases writes with
      | zero => simp [mutate, missing, grant, Mutation.requiredWrites]
      | succ n =>
        cases time : before.revokedAt <;>
          simp [mutate, missing, grant, Mutation.requiredWrites, time, step, revoke, StoredToken.status, found]
        rw [← time]
    | erase =>
      obtain ⟨committed, cleared, rollback⟩ := erase_atomic before.rows writes
      cases ok : (eraseRows before.rows writes).2 with
      | false =>
        have fail : ¬ 2 ≤ writes := by simp [← committed, ok]
        simp [mutate, missing, grant, Mutation.requiredWrites, fail, ok, rollback ok]
      | true =>
        have done := committed.mp ok
        simp [mutate, missing, grant, Mutation.requiredWrites, done, ok, cleared ok, step, erase]
        rfl

theorem failed_mutation_preserves_record (id : ι) (before : StoredToken)
    (action : Mutation) (p : Policy ι) (stamp writes : Nat)
    (failed : ¬ OperationPermitted p (action.request id) ∨
      writes < action.requiredWrites) :
    mutate id before action p stamp writes = (before, false) := by
  obtain ⟨ok, rollback, _⟩ := mutation_consistent id before action p stamp writes
  have rejected : (mutate id before action p stamp writes).2 = false := by
    apply Bool.eq_false_iff.mpr
    intro accepted
    obtain ⟨_, grant, enough⟩ := ok.mp accepted
    exact failed.elim (· grant) (Nat.not_lt.mpr enough)
  exact Prod.ext (rollback rejected) rejected

theorem committed_mutation_blocks_resolve {α : Type} (id : ι) (before : StoredToken)
    (action : Mutation) (p : Policy ι) (stamp writes : Nat)
    (committed : (mutate id before action p stamp writes).2 = true)
    (later : List (Mutation × Policy ι)) (allowed : Bool) (reader : α) :
    resolve (run id (mutate id before action p stamp writes).1.status later) allowed reader = none := by
  obtain ⟨ok, _, success⟩ := mutation_consistent id before action p stamp writes
  obtain ⟨existsRow, grant, _⟩ := ok.mp committed
  rw [(success committed).1]
  cases action with
  | erase => exact no_resolve_after_erase id p grant before.status later allowed reader
  | revoke =>
    cases h : before.status with
    | missing => exact (existsRow h).elim
    | active => exact no_resolve_after_revoke id p grant later allowed reader
    | revoked => exact inactive_cannot_resolve _ (inactive_stays_inactive id .revoked
        (by decide) ((.revoke, p) :: later)) allowed reader

theorem committed_inactive (id : ι) (before : StoredToken) (action : Mutation)
    (p : Policy ι) (stamp writes : Nat)
    (ok : (mutate id before action p stamp writes).2 = true) :
    (mutate id before action p stamp writes).1.status ≠ .active := by
  have blocked : resolve (mutate id before action p stamp writes).1.status true () = none :=
    committed_mutation_blocks_resolve id before action p stamp writes ok [] true ()
  intro active
  rw [active] at blocked
  contradiction

example : mutate 1 ⟨storedRows ["tag"], none⟩ .revoke (fun _ _ => true) 7 1 =
    (⟨storedRows ["tag"], some 7⟩, true) := by decide

example : mutate 1 ⟨storedRows ["tag"], some 7⟩ .erase (fun _ _ => true) 9 2 =
    (⟨emptyRows, none⟩, true) := by decide

example : mutate 1 ⟨storedRows ["tag"], some 7⟩ .revoke (fun _ _ => true) 9 1 =
    (⟨storedRows ["tag"], some 7⟩, true) := by decide

example : mutate 1 ⟨storedRows ["tag"], some 7⟩ .erase (fun _ _ => true) 9 1 =
    (⟨storedRows ["tag"], some 7⟩, false) := by decide

example : mutate 1 ⟨storedRows ["tag"], none⟩ .erase (fun _ _ => false) 9 2 =
    (⟨storedRows ["tag"], none⟩, false) := by decide

end Azukari.Vault
