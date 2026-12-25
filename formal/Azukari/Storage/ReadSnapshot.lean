import Azukari.Storage.GuardedOperations
import Azukari.Search.SearchCompleteness

namespace Azukari.Storage.ReadSnapshot

open Azukari.Authorization Azukari.Vault Azukari.Search GuardedOperations

/-!
A dedicated SQLite connection outside a caller transaction may still have a
read snapshot pinned by a SELECT. Assume only the candidate cursor is open,
and that fetching to end releases that snapshot. A callback can start another
operation on this PDO at any yield, even before the old search has finished.
-/
variable {σ α : Type}

/-- The visible state for a new statement while a cursor pins an earlier read. -/
def visible (pinned : Option σ) (current : σ) : σ := pinned.getD current

/-- Fetching a row keeps the snapshot. The end-of-data fetch releases it.
    Rows already copied to PHP can still be processed in their original order. -/
def drain (pinned : Option σ) : List α → List α × Option σ
  | [] => ([], none)
  | r :: rs =>
    let rest := drain pinned rs
    (r :: rest.1, rest.2)

theorem drain_complete (pinned : Option σ) (rows : List α) :
    drain pinned rows = (rows, none) := by
  induction rows with
  | nil => rfl
  | cons _ _ ih => simp only [drain, ih]

/-- At every callback, including after skipping denied candidates, only the
    buffered rows come from the old snapshot. A nested statement sees current. -/
theorem callback_view (old current : σ) (rows : List α) (processed : Nat) :
    let buf := drain (some old) rows
    (buf.1.drop processed, visible buf.2 current) = (rows.drop processed, current) := by
  simp [drain_complete, visible]

variable {ι : Type}

/-- A committed revoke or erase prevents a new resolve and a new batch starting
    with this token, even if search still has candidates from before the write. -/
theorem new_reads_after_commit (ctx : Lookup) (db : TokenTable ι) (req : ReadRequest ι)
    (action : Mutation) (p : Policy ι) (stamp writes : Nat) (rows : List α)
    (rest : List (ReadRequest ι))
    (committed : (changeRecord false ctx db req.token action p stamp writes).2 = true) :
    let current := (changeRecord false ctx db req.token action p stamp writes).1
    let view := visible (drain (some db) rows).2 current
    (readOne false ctx view req).2 = none ∧ (readBatch false ctx view (req :: rest)).2 = none := by
  dsimp only
  rw [drain_complete, nonempty_batch_equivalent, List.mapM_cons]
  suffices h : (readOne false ctx (changeRecord false ctx db req.token action p stamp writes).1
      req).2 = none by
    exact ⟨h, by simp [visible, h]⟩
  rw [(resolve_boundary ..).2 rfl]
  rw [(mutation_boundary ..).2 rfl] at committed ⊢
  unfold mutateToken at committed ⊢
  cases found : fetch ctx db (ctx.digest req.token) with
  | none => simp [found] at committed
  | some row =>
    simp only [found] at committed ⊢
    rw [if_pos committed]
    exact fresh_read_after_mutation ctx db req row action p stamp writes committed

theorem new_search_excludes_inactive (q : IndexedQuery) (old current : List IndexedQuery.Row)
    (r : IndexedQuery.Row) (inactive : r ∉ current ∨ r.stored.status ≠ .active) :
    r ∉ q.hits (visible (drain (some old) (q.candidates old)).2 current) := by
  rw [drain_complete, visible, Option.getD_none]
  intro hit
  obtain ⟨member, expected, _⟩ := (q.hit_iff ..).mp hit
  exact inactive.elim (· member) (· expected.2.1)

example : visible (some 1) 2 = 1 := rfl
example : drain (some 1) ["a", "b"] = (["a", "b"], none) := rfl

end Azukari.Storage.ReadSnapshot
