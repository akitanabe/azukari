namespace Azukari.Storage

/-- Each key version has an independent counter. An absent row represents zero.
    Assume serialized reservations and no external changes to the counters. -/
abbrev Usage := String → Nat

def attemptLimit : Nat := 16_777_216

def ReservationCorrect (initial : Usage) (key : String) (final : Usage) (accepted : Bool) : Prop :=
  (accepted = true ↔ initial key < attemptLimit) ∧
  final key = initial key + (if accepted then 1 else 0) ∧
  ∀ other, other ≠ key → final other = initial other

/-- The guarded increment commits before encryption and record insertion. -/
def reserveAttempt (usage : Usage) (key : String) : Usage × Bool :=
  if usage key < attemptLimit then
    (fun k => if k == key then usage k + 1 else usage k, true)
  else (usage, false)

theorem reservation_correct (usage : Usage) (key : String) :
    ReservationCorrect usage key (reserveAttempt usage key).1 (reserveAttempt usage key).2 := by
  unfold ReservationCorrect reserveAttempt
  split <;> rename_i h <;> simp [h]

theorem reservation_preserves_limit (usage : Usage) (key : String)
    (h : ∀ k, usage k ≤ attemptLimit) :
    ∀ k, (reserveAttempt usage key).1 k ≤ attemptLimit := by
  intro k
  by_cases same : k = key
  · subst k
    unfold reserveAttempt
    split
    · rename_i below
      simpa using Nat.succ_le_of_lt below
    · exact h key
  · rw [(reservation_correct usage key).2.2 k same]
    exact h k

theorem exhausted_unchanged (usage : Usage) (key : String) (h : usage key ≥ attemptLimit) :
    reserveAttempt usage key = (usage, false) := by
  simp [reserveAttempt, Nat.not_lt.mpr h]

example : (reserveAttempt (fun _ => 0) "key").1 "key" = 1 := by decide
example : (reserveAttempt (fun _ => attemptLimit) "key").2 = false := by decide

end Azukari.Storage
