import Azukari.Storage.ConnectionValidity
import Azukari.Storage.GuardedOperations

namespace Azukari.Storage.ConnectionBoundary

open Azukari.Authorization Azukari.Vault Azukari.Search GuardedOperations

/-- A PDO store retains the same backend and schema for its lifetime.
    The application can still change mutable attributes between calls. -/
structure Entry where
  backend : Backend
  schemaBytes : Nat
  initial : Connection
  accepted : acceptsConnection backend initial schemaBytes = true
  current : Connection
  sameDriver : current.driver = initial.driver
  inTransaction : Bool

variable (e : Entry)

def MayRun : Prop :=
  Compatible e.backend e.current e.schemaBytes ∧ MayEnter e.inTransaction

/-- requireOutsideTransaction checks current settings before transaction state.
    The existing operation models use a single bit for entry rejection. -/
def blocked : Bool := !settingsOK e.backend e.current || e.inTransaction

theorem entry_iff : blocked e = false ↔ MayRun e := by
  have accepted := e.accepted
  unfold MayRun
  rw [← connection_valid_iff]
  unfold acceptsConnection at accepted ⊢
  rw [e.sameDriver, (Bool.and_eq_true _ _).mp accepted |>.2]
  simp [blocked, MayEnter]

variable {σ α : Type}

/-- A failed check preserves state and returns the operation's failure result.
    On success, the outcome is exactly that of the original operation. -/
def Enforced (initial : σ) (rejection : α) (outside actual : σ × α) : Prop :=
  (¬MayRun e → actual = (initial, rejection)) ∧ (MayRun e → actual = outside)

theorem enforce {initial : σ} {rejection : α} {outside actual : σ × α}
    (boundary : AtBoundary (blocked e) initial rejection outside actual) :
    Enforced e initial rejection outside actual := by
  unfold Enforced
  rw [← entry_iff]
  exact ⟨fun h => boundary.1 (by simpa using h), boundary.2⟩

variable {ι : Type}

theorem reads (ctx : Lookup) (db : TokenTable ι) (req : ReadRequest ι) (rs : List (ReadRequest ι)) :
    Enforced e db none (db, resolveToken ctx db req) (readOne (blocked e) ctx db req) ∧
    Enforced e db none (db, resolveBatch ctx db rs) (readBatch (blocked e) ctx db rs) :=
  ⟨enforce e (resolve_boundary ..), enforce e (resolve_many_boundary ..)⟩

theorem empty_batch_rejected (ctx : Lookup) (db : TokenTable ι)
    (invalid : settingsOK e.backend e.current = false) :
    readBatch (blocked e) ctx db [] = (db, none) := by
  rw [show blocked e = true by simp [blocked, invalid]]
  exact (empty_batch_boundary ..).1

theorem revoke_and_erase (ctx : Lookup) (db : TokenTable ι) (token : Token)
    (action : Mutation) (p : Policy ι) (stamp writes : Nat) :
    Enforced e db false (mutateToken ctx token action p stamp writes db)
      (changeRecord (blocked e) ctx db token action p stamp writes) :=
  enforce e (mutation_boundary ..)

theorem issuance (req : IssueInput ι) (key : String) (tags : List String)
    (writes : Nat) (usage : Usage) :
    Enforced e usage (emptyRows, false)
      (persistIssue { req with inTransaction := false } key tags writes usage)
      (persistIssue { req with inTransaction := blocked e } key tags writes usage) :=
  enforce e (issue_boundary { req with inTransaction := blocked e } key tags writes usage)

theorem search (q : Query) (calls : SearchCalls) (rows : Attempts) :
    Enforced e rows none (rows, runSearch q { calls with inTransaction := false } rows)
      (rows, runSearch q { calls with inTransaction := blocked e } rows) :=
  enforce e (search_boundary q { calls with inTransaction := blocked e } rows)

private def mysql (auto caller : Bool) : Entry :=
  ⟨.mysql, 58, { driver := "mysql" }, rfl, { driver := "mysql", autocommit := auto }, rfl, caller⟩

example : MayRun (mysql true false) := (entry_iff _).mp rfl
example : blocked (mysql false false) = true := rfl
example : blocked (mysql true true) = true := rfl

end Azukari.Storage.ConnectionBoundary
