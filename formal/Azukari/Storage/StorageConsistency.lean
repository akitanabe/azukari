import Azukari.Storage.EncryptionUsage
import Azukari.Storage.TransactionBoundary

namespace Azukari.Storage

/-- Presence of rows for one record ID. Tags are listed in write order.
    Model an insertion at a fresh ID or an erasure after a successful lookup.
    Assume atomic commit/rollback and the configured SQLite trigger or MySQL
    cascade for tag removal. Concurrent transactions and DB failures with
    unknown commit status are outside this model. -/
structure Rows where
  token : Bool
  payload : Bool
  tags : List String
  deriving DecidableEq

def emptyRows : Rows := ⟨false, false, []⟩
def storedRows (tags : List String) : Rows := ⟨true, true, tags⟩

/-- Only the complete target or the original state may be visible. -/
def Atomic (initial target : Rows) (completed : Prop) (result : Rows × Bool) : Prop :=
  (result.2 = true ↔ completed) ∧
  (result.2 = true → result.1 = target) ∧
  (result.2 = false → result.1 = initial)

private abbrev Write := Rows → Rows

/-- The next statement fails after the given number of successful writes. -/
private def stage : List Write → Nat → Rows → Option Rows
  | [], _, rows => some rows
  | _ :: _, 0, _ => none
  | w :: ws, n + 1, rows => stage ws n (w rows)

private def transaction (initial : Rows) (writes : List Write) (n : Nat) : Rows × Bool :=
  match stage writes n initial with
  | some rows => (rows, true)
  | none => (initial, false)

private theorem stage_eq (writes : List Write) (n : Nat) (rows : Rows) :
    stage writes n rows =
      if writes.length ≤ n then some (writes.foldl (fun r w => w r) rows) else none := by
  induction writes generalizing n rows with
  | nil => simp [stage]
  | cons w ws ih => cases n <;> simp [stage, ih]

private def addTag (tag : String) (rows : Rows) : Rows :=
  { rows with tags := rows.tags ++ [tag] }

private theorem append_tags (tags : List String) (rows : Rows) :
    (tags.map addTag).foldl (fun r w => w r) rows = { rows with tags := rows.tags ++ tags } := by
  induction tags generalizing rows with
  | nil => simp
  | cons tag tags ih => simp [ih, addTag]

def insertRows (tags : List String) (n : Nat) : Rows × Bool :=
  transaction emptyRows ((fun r => { r with token := true }) ::
    (fun r => { r with payload := true }) :: tags.map addTag) n

theorem insert_atomic (tags : List String) (n : Nat) :
    Atomic emptyRows (storedRows tags) (tags.length + 2 ≤ n) (insertRows tags n) := by
  simp [Atomic, insertRows, transaction, stage_eq, append_tags, emptyRows, storedRows]
  split <;> simp_all

def eraseRows (initial : Rows) (n : Nat) : Rows × Bool :=
  transaction initial [fun r => { r with payload := false },
    fun r => { r with token := false, tags := [] }] n

theorem erase_atomic (initial : Rows) (n : Nat) :
    Atomic initial emptyRows (2 ≤ n) (eraseRows initial n) := by
  simp [Atomic, eraseRows, transaction, stage_eq, emptyRows]
  split <;> simp_all

/-- The reservation is outside the transaction that writes token, payload and tags. -/
def reserveAndInsert (key : String) (tags : List String) (n : Nat) (usage : Usage) :
    Usage × (Rows × Bool) :=
  let (updated, accepted) := reserveAttempt usage key
  (updated, if accepted then insertRows tags n else (emptyRows, false))

theorem failed_insert_consumes_attempt (usage : Usage) (key : String) (tags : List String)
    (n : Nat) (available : usage key < attemptLimit) (failure : n < tags.length + 2) :
    (reserveAndInsert key tags n usage).1 key = usage key + 1 ∧
    (reserveAndInsert key tags n usage).2 = (emptyRows, false) := by
  obtain ⟨ok, count, _⟩ := reservation_correct usage key
  have accepted := ok.mpr available
  obtain ⟨success, _, rollback⟩ := insert_atomic tags n
  have failed : (insertRows tags n).2 = false := by
    simpa using mt success.mp (Nat.not_le.mpr failure)
  have result : insertRows tags n = (emptyRows, false) := Prod.ext (rollback failed) failed
  simp [reserveAndInsert, accepted, count, result]

theorem exhausted_blocks_insert (usage : Usage) (key : String) (tags : List String)
    (n : Nat) (h : usage key ≥ attemptLimit) :
    reserveAndInsert key tags n usage = (usage, emptyRows, false) := by
  simp [reserveAndInsert, exhausted_unchanged usage key h]

theorem caller_transaction_blocks_reservation (usage : Usage) (key : String)
    (tags : List String) (n : Nat) :
    guarded true (reserveAndInsert key tags n) usage = (usage, none) :=
  caller_transaction_unchanged _ _

example : insertRows ["a", "b"] 3 = (emptyRows, false) := by decide
example : eraseRows (storedRows ["a", "b"]) 2 = (emptyRows, true) := by decide

end Azukari.Storage
