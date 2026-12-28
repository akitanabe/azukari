import Azukari.Storage.TransactionBoundary
import Azukari.Vault.BatchEquivalence
import Azukari.Vault.MutationConsistency
import Azukari.Vault.Issue
import Azukari.Search.SearchFailure

namespace Azukari.Storage.GuardedOperations

open Azukari.Authorization Azukari.Vault Azukari.Search

/-!
Vault calls requireOutsideTransaction on entry. VaultSearch checks on first
advance because transaction state may change after creating the generator.
Assume a compatible connection that reports transaction state accurately. Use the
same snapshots, policy outcomes and write budgets as the individual operations.
Read inputs describe what a lookup would observe if entered. The state here covers
the modeled rows and counters, excluding any side effects of external callbacks.
-/

/-- A caller transaction requires rejection without changing the initial state.
    Otherwise the result, including any failure, must agree with the operation. -/
def AtBoundary {σ α : Type} (caller : Bool) (initial : σ) (rejection : α)
    (outside actual : σ × α) : Prop :=
  (caller = true → actual = (initial, rejection)) ∧
  (MayEnter caller → actual = outside)

/-- Translate a rejected entry to the operation's existing failure representation. -/
private def invoke {σ α : Type} (caller : Bool) (rejection : α) (body : σ → σ × α)
    (initial : σ) : σ × α :=
  let result := guarded caller body initial
  (result.1, result.2.getD rejection)

private theorem invoke_boundary {σ α : Type} (caller : Bool) (rejection : α)
    (body : σ → σ × α) (initial : σ) :
    AtBoundary caller initial rejection (body initial) (invoke caller rejection body initial) := by
  constructor
  · intro active
    rw [invoke, active, caller_transaction_unchanged]
    rfl
  · intro outside
    unfold MayEnter at outside
    rw [invoke, outside, outside_runs_body]
    rfl

variable {ι : Type}

def readOne (caller : Bool) (ctx : Lookup) (db : TokenTable ι) (req : ReadRequest ι) :=
  invoke caller none (fun table => (table, resolveToken ctx table req)) db

theorem resolve_boundary (caller : Bool) (ctx : Lookup) (db : TokenTable ι) (req : ReadRequest ι) :
    AtBoundary caller db none (db, resolveToken ctx db req) (readOne caller ctx db req) :=
  invoke_boundary caller none (fun table => (table, resolveToken ctx table req)) db

def readBatch (caller : Bool) (ctx : Lookup) (db : TokenTable ι) (rs : List (ReadRequest ι)) :=
  invoke caller none (fun table => (table, resolveBatch ctx table rs)) db

theorem resolve_many_boundary (caller : Bool) (ctx : Lookup) (db : TokenTable ι)
    (rs : List (ReadRequest ι)) :
    AtBoundary caller db none (db, resolveBatch ctx db rs) (readBatch caller ctx db rs) :=
  invoke_boundary caller none (fun table => (table, resolveBatch ctx table rs)) db

/-- A nonempty batch agrees with sequential guarded resolves, including when
    the first read is rejected at entry to a caller transaction. -/
theorem nonempty_batch_equivalent (caller : Bool) (ctx : Lookup) (db : TokenTable ι)
    (first : ReadRequest ι) (rest : List (ReadRequest ι)) :
    (readBatch caller ctx db (first :: rest)).2 =
      (first :: rest).mapM (fun req => (readOne caller ctx db req).2) := by
  have batch := resolve_many_boundary caller ctx db (first :: rest)
  cases caller with
  | true =>
    rw [batch.1 rfl, List.mapM_cons, (resolve_boundary true ctx db first).1 rfl]
    rfl
  | false =>
    have single (req : ReadRequest ι) :=
      (resolve_boundary false ctx db req).2 rfl
    simp only [batch.2 rfl, single]
    exact batch_equivalent ..

/-- Even an empty resolveMany must fail inside a transaction. Mapping individual
    guarded reads over an empty list would incorrectly bypass this check. -/
theorem empty_batch_boundary (ctx : Lookup) (db : TokenTable ι) :
    readBatch true ctx db [] = (db, none) ∧ readBatch false ctx db [] = (db, some []) := by
  refine ⟨(resolve_many_boundary ..).1 rfl, ?_⟩
  rw [(resolve_many_boundary false ctx db []).2 rfl, batch_equivalent ctx db []]
  rfl

/-- The authorized lookup and the write share one transaction. Only successful
    writes publish the new record state under the original hash. -/
def mutateToken (ctx : Lookup) (token : Token) (action : Mutation) (p : Policy ι)
    (stamp writes : Nat) (db : TokenTable ι) : TokenTable ι × Bool :=
  match fetch ctx db (ctx.digest token) with
  | none => (db, false)
  | some row =>
    let result := mutate row.id row.stored action p stamp writes
    (if result.2 then afterMutation db (ctx.digest token) row result.1 else db, result.2)

def changeRecord (caller : Bool) (ctx : Lookup) (db : TokenTable ι) (token : Token)
    (action : Mutation) (p : Policy ι) (stamp writes : Nat) :=
  invoke caller false (mutateToken ctx token action p stamp writes) db

theorem mutation_boundary (caller : Bool) (ctx : Lookup) (db : TokenTable ι) (token : Token)
    (action : Mutation) (p : Policy ι) (stamp writes : Nat) :
    AtBoundary caller db false (mutateToken ctx token action p stamp writes db)
      (changeRecord caller ctx db token action p stamp writes) :=
  invoke_boundary ..

/-- Revoke and erase must target the ID from the same schema and key version.
    A revoked row can still be looked up for either operation. -/
theorem mutation_committed_iff (caller : Bool) (ctx : Lookup) (db : TokenTable ι) (token : Token)
    (action : Mutation) (p : Policy ι) (stamp writes : Nat) :
    (changeRecord caller ctx db token action p stamp writes).2 = true ↔
      MayEnter caller ∧ ∃ row, Identifies ctx db token row ∧
        OperationPermitted p (action.request row.id) ∧ action.requiredWrites ≤ writes := by
  have boundary := mutation_boundary caller ctx db token action p stamp writes
  cases caller with
  | true => simp [boundary.1 rfl, MayEnter]
  | false =>
    rw [boundary.2 rfl, and_iff_right (show MayEnter false from rfl)]
    simp only [← lookup_iff, mutateToken]
    cases h : fetch ctx db (ctx.digest token) with
    | none => simp
    | some row =>
      have found := ((lookup_iff ..).mp h).2.2.2
      simp [(mutation_consistent row.id row.stored action p stamp writes).1, found]

theorem failed_mutation_unchanged (caller : Bool) (ctx : Lookup) (db : TokenTable ι) (token : Token)
    (action : Mutation) (p : Policy ι) (stamp writes : Nat)
    (failed : (changeRecord caller ctx db token action p stamp writes).2 = false) :
    (changeRecord caller ctx db token action p stamp writes).1 = db := by
  have boundary := mutation_boundary caller ctx db token action p stamp writes
  cases caller with
  | true => rw [boundary.1 rfl]
  | false =>
    rw [boundary.2 rfl] at failed ⊢
    unfold mutateToken at failed ⊢
    cases h : fetch ctx db (ctx.digest token) <;> simp_all

/-- Issue already includes the guard. On rejection the fresh identity has no
    rows, and no usage is charged, even when all writes would have succeeded. -/
theorem issue_boundary (req : IssueInput ι) (key : String) (tags : List String)
    (writes : Nat) (usage : Usage) :
    AtBoundary req.inTransaction usage (emptyRows, false)
      (persistIssue { req with inTransaction := false } key tags writes usage)
      (persistIssue req key tags writes usage) := by
  let body := persistIssue { req with inTransaction := false } key tags writes
  have agrees : persistIssue req key tags writes usage =
      invoke req.inTransaction (emptyRows, false) body usage := by
    cases req with
    | mk caller policy fields unique nullable input encoded => cases caller <;> rfl
  rw [agrees]
  exact invoke_boundary ..

/-- Search already includes the guard. Rejection returns no result list, even
    with zero candidates. The observed snapshot stays unchanged. -/
theorem search_boundary (q : Query) (calls : SearchCalls) (rows : Attempts) :
    AtBoundary calls.inTransaction rows none
      (rows, runSearch q { calls with inTransaction := false } rows)
      (rows, runSearch q calls rows) := by
  let body := fun rs => (rs, runSearch q { calls with inTransaction := false } rs)
  have agrees : (rows, runSearch q calls rows) = invoke calls.inTransaction none body rows := by
    cases calls with
    | mk caller schema tag store => cases caller <;> rfl
  rw [agrees]
  exact invoke_boundary ..

private def ctx : Lookup := ⟨[97], "v1", fun _ => "h"⟩
private def db : TokenTable Nat :=
  fun _ => some ⟨1, [97], "v1", ⟨storedRows ["tag"], none⟩, fun _ => .bytes []⟩
private def token : Token := ⟨List.replicate 64 97, (Token.valid_token_iff _).mp (by decide)⟩

example : changeRecord true ctx db token .erase (fun _ _ => true) 9 2 = (db, false) := rfl
example : (changeRecord false ctx db token .revoke (fun _ _ => true) 9 1).2 = true := rfl
example : (changeRecord false { ctx with version := "v2" } db token .erase
    (fun _ _ => true) 9 2).2 = false := rfl

end Azukari.Storage.GuardedOperations
