import Azukari.Vault.Resolve

namespace Azukari.Vault

/-- One observation per input occurrence in Vault::resolveMany. The store may
    batch distinct lookups, but the caller's original list drives authorization.
    A missing lookup carries an unused snapshot. No field read is modeled here. -/
structure Observation (α : Type) where
  status : Status
  allowed : Bool
  snapshot : α

variable {α : Type}

/-- The output has the same order and multiplicities as the input. -/
def BatchCorrect (requests : List (Observation α)) (results : List α) : Prop :=
  (∀ r ∈ requests, r.status = .active ∧ r.allowed = true) ∧
  results = requests.map Observation.snapshot

def resolveMany (requests : List (Observation α)) : Option (List α) :=
  requests.mapM fun r => resolve r.status r.allowed r.snapshot

theorem resolve_many_iff (requests : List (Observation α)) (results : List α) :
    resolveMany requests = some results ↔ BatchCorrect requests results := by
  induction requests generalizing results with
  | nil => simp [resolveMany, BatchCorrect] <;> exact eq_comm
  | cons r rs ih =>
    unfold resolveMany at ih ⊢
    rw [List.mapM_cons]
    simp [BatchCorrect, Option.bind_eq_some, resolve_eq_some_iff, ih]
    constructor
    · rintro ⟨_, ⟨active, allowed, rfl⟩, _, ⟨tail, rfl⟩, rfl⟩
      exact ⟨⟨⟨active, allowed⟩, tail⟩, rfl⟩
    · rintro ⟨⟨⟨active, allowed⟩, tail⟩, rfl⟩
      exact ⟨_, ⟨active, allowed, rfl⟩, _, ⟨tail, rfl⟩, rfl⟩

theorem invalid_member_fails_batch {requests : List (Observation α)}
    {r : Observation α} (member : r ∈ requests) (bad : r.status ≠ .active ∨ r.allowed = false) :
    resolveMany requests = none := by
  cases h : resolveMany requests with
  | none => rfl
  | some results =>
    obtain ⟨active, allowed⟩ := ((resolve_many_iff _ _).mp h).1 r member
    simp [active, allowed] at bad

example : resolveMany (α := Nat) [] = some [] := rfl
example : resolveMany [⟨.active, true, 2⟩, ⟨.active, true, 1⟩, ⟨.active, true, 2⟩] =
    some [2, 1, 2] := by decide
example : resolveMany [⟨.active, true, 2⟩, ⟨.revoked, true, 1⟩] = none := by decide

end Azukari.Vault
