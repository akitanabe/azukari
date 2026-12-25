namespace Azukari.Storage

/-- The entry guard in Vault and VaultSearch. Assume PDO reports the caller's
    transaction accurately. The guard precedes even the empty-batch return. -/
def MayEnter (inTransaction : Bool) : Prop :=
  inTransaction = false

/-- The outer option distinguishes rejection at the boundary from the body's result. -/
def guarded {σ α : Type} (inTransaction : Bool) (body : σ → σ × α) (initial : σ) :
    σ × Option α :=
  if inTransaction then (initial, none)
  else
    let (final, result) := body initial
    (final, some result)

theorem guarded_enters_iff {σ α : Type} (active : Bool) (body : σ → σ × α) (s : σ) :
    (guarded active body s).2.isSome = true ↔ MayEnter active := by
  cases active <;> simp [guarded, MayEnter]

theorem caller_transaction_unchanged {σ α : Type} (body : σ → σ × α) (s : σ) :
    guarded true body s = (s, none) := rfl

theorem outside_runs_body {σ α : Type} (body : σ → σ × α) (s : σ) :
    guarded false body s = ((body s).1, some (body s).2) := rfl

example : guarded true (fun n => (n + 1, ())) 0 = (0, none) := rfl
example : guarded false (fun n => (n + 1, ())) 0 = (1, some ()) := rfl

end Azukari.Storage
