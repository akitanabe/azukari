import Azukari.Vault.IndexedIssue

namespace Azukari.Vault.IssueFailure

open Azukari.Authorization Azukari.Record Azukari.Search Azukari.Storage

/-!
Vault::issue on a compatible connection with one fresh ID. Assume the serialized
reservation and atomic writes of IndexedIssue. A failed reservation leaves the
counter unchanged. Ambiguous commits and external callback effects are excluded.
Key versions are opaque identifiers. PHP encoding failures are external outcomes.
-/

inductive Stage where
  | entry | authorize | normalize | encode | identity | tokenKey | dataKey | format
  | reserve | associatedData | encrypt | indexKey | tags | insert
  deriving DecidableEq

/-- A flag matters only if its stage is reached. Identity covers random token
    and ID generation. Key stages include version selection and key retrieval.
    The insert outcome comes from the write budget and unique token hash. -/
structure Calls where
  entry : Bool := true
  authorize : Bool := true
  identity : Bool := true
  tokenKey : Bool := true
  dataKey : Bool := true
  format : Bool := true
  reserve : Bool := true
  associatedData : Bool := true
  encrypt : Bool := true
  indexKey : Bool := true
  tags : Bool := true

variable {ι : Type} (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι) (token : Token)
  (c : Calls)

/-- Permission, encoding and preparation must all succeed before the store can
    commit a reservation. An attempted reservation alone does not count. -/
def Reserved : Prop :=
  ReadyToReserve w.req ∧ w.usage w.dataKey < attemptLimit ∧ c.entry ∧ c.authorize ∧
    c.identity ∧ c.tokenKey ∧ c.dataKey ∧ c.format ∧ c.reserve

/-- An indexed schema requests the index key even if all indexed fields are null.
    Only actual string entries need tag generation. -/
def PayloadReady : Prop :=
  c.associatedData ∧ c.encrypt ∧
    (w.indexes ≠ [] → c.indexKey = true ∧ (w.tags ≠ [] → c.tags = true))

private abbrev Steps := List (Stage × Bool)

/-- Include the first failing call and omit everything that follows it. -/
private def trace : Steps → List Stage
  | [] => []
  | (stage, ok) :: more => stage :: if ok then trace more else []

private def preparation : Steps :=
  [(.entry, c.entry && !w.req.inTransaction),
   (.authorize, c.authorize && authorized w.req.policy .issue),
   (.normalize, (normalize w.req.fields w.req.nullable (some w.req.input)).isSome),
   (.encode, w.req.encoded), (.identity, c.identity), (.tokenKey, c.tokenKey),
   (.dataKey, c.dataKey), (.format, c.format),
   (.reserve, c.reserve && (reserveAttempt w.usage w.dataKey).2)]

private def payload : Steps :=
  [(.associatedData, c.associatedData), (.encrypt, c.encrypt)] ++
    if w.indexes.isEmpty then [] else
      (.indexKey, c.indexKey) :: if w.tags.isEmpty then [] else [(.tags, c.tags)]

structure Outcome where
  stages : List Stage
  usage : Usage
  stored : Rows × Bool

def run : Outcome :=
  let first := preparation w c
  if first.all Prod.snd then
    let charged := (reserveAttempt w.usage w.dataKey).1
    let next := payload w c
    let stages := trace first ++ trace next
    if next.all Prod.snd then
      let write := IndexedIssue.checkedWrite ctx db w token
      ⟨stages ++ [.insert], charged, insertRows w.tags write.writes⟩
    else ⟨stages, charged, emptyRows, false⟩
  else ⟨trace first, w.usage, emptyRows, false⟩

private theorem prepared_iff : (preparation w c).all Prod.snd = true ↔ Reserved w c := by
  simp [preparation, Reserved, ← ready_to_reserve_iff, readyToReserve,
    (reservation_correct w.usage w.dataKey).1, and_assoc, and_comm, and_left_comm]

private theorem payload_iff : (payload w c).all Prod.snd = true ↔ PayloadReady w c := by
  by_cases indexes : w.indexes = [] <;> by_cases tags : w.tags = [] <;>
    simp [payload, PayloadReady, indexes, tags, and_assoc]

private theorem usage_after :
    (run ctx db w token c).usage =
      if (preparation w c).all Prod.snd then (reserveAttempt w.usage w.dataKey).1 else w.usage := by
  simp only [run]
  repeat' split
  all_goals first | rfl | contradiction

theorem charged_iff :
    (run ctx db w token c).usage w.dataKey = w.usage w.dataKey + 1 ↔ Reserved w c := by
  rw [usage_after]
  split
  · rename_i ready
    have reserved := (prepared_iff w c).mp ready
    obtain ⟨accepted, count, _⟩ := reservation_correct w.usage w.dataKey
    simp [count, accepted.mpr reserved.2.1, reserved]
  · rename_i rejected
    simp [← prepared_iff, rejected]

theorem other_keys_unchanged (other : String) (different : other ≠ w.dataKey) :
    (run ctx db w token c).usage other = w.usage other := by
  rw [usage_after]
  split
  · exact (reservation_correct w.usage w.dataKey).2.2 other different
  · rfl

/-- At insertion the extended execution agrees with the original model,
    including rollback after a partial insert or a duplicate token hash. -/
theorem reaches_insert (reserved : Reserved w c) (ready : PayloadReady w c) :
    let result := run ctx db w token c
    result.stages = trace (preparation w c) ++ trace (payload w c) ++ [.insert] ∧
    (result.usage, result.stored) = IndexedIssue.effects ctx db w token := by
  have allowed := (ready_to_reserve_iff w.req).mpr reserved.1
  have available := (reservation_correct w.usage w.dataKey).1.mpr reserved.2.1
  simp only [run, prepared_iff, reserved, payload_iff, ready, if_true]
  refine ⟨trivial, ?_⟩
  change _ = persistIssue w.req w.dataKey w.tags (IndexedIssue.checkedWrite ctx db w token).writes w.usage
  simp only [persistIssue, allowed, if_true, reserveAndInsert, available]

theorem issue_atomic :
    Atomic emptyRows (storedRows w.tags)
      (Reserved w c ∧ PayloadReady w c ∧ IndexedIssue.CanCommit ctx db w token)
      (run ctx db w token c).stored := by
  by_cases reserved : Reserved w c
  · by_cases ready : PayloadReady w c
    · have same := congrArg Prod.snd (reaches_insert ctx db w token c reserved ready).2
      simpa only [reserved, ready, true_and, ← same] using
        IndexedIssue.indexed_issue_atomic ctx db w token
    · simp only [run, prepared_iff, payload_iff, reserved, ready, if_true, if_false]
      simp [Atomic]
  · simp only [run, prepared_iff, reserved, if_false]
    simp [Atomic]

theorem no_partial_rows (failed : (run ctx db w token c).stored.2 = false) :
    (run ctx db w token c).stored.1 = emptyRows :=
  (issue_atomic ctx db w token c).2.2 failed

private theorem traced_stage {steps : Steps} {stage : Stage} (h : stage ∈ trace steps) :
    stage ∈ steps.map Prod.fst := by
  induction steps with
  | nil => contradiction
  | cons step more ih =>
    obtain ⟨event, ok⟩ := step
    cases ok <;> simp [trace] at h ⊢
    · exact .inl h
    · exact h.imp_right (fun t => by simpa using ih t)

/-- A failure in PayloadContext::associatedData is already chargeable even
    though the cipher's encrypt method has not been called yet. -/
theorem associated_data_iff :
    Stage.associatedData ∈ (run ctx db w token c).stages ↔ Reserved w c := by
  by_cases reserved : Reserved w c
  · have reached : Stage.associatedData ∈ trace (payload w c) := by
      simp [payload, trace]
    simp only [run, prepared_iff, reserved, if_true]
    split <;> simp [reached]
  · simp only [run, prepared_iff, reserved, if_false, iff_false]
    intro visited
    have := traced_stage visited
    simp [preparation] at this

theorem insert_attempted_iff :
    Stage.insert ∈ (run ctx db w token c).stages ↔ Reserved w c ∧ PayloadReady w c := by
  have before : Stage.insert ∉ trace (preparation w c) := by
    intro visited
    have := traced_stage visited
    simp [preparation] at this
  have after : Stage.insert ∉ trace (payload w c) := by
    intro visited
    have := traced_stage visited
    unfold payload at this
    split at this
    · simp at this
    · split at this <;> simp at this
  simp only [run]
  repeat' split
  all_goals simp only [prepared_iff, payload_iff] at *
  all_goals simp_all

theorem before_reservation_failure (notReserved : ¬Reserved w c) :
    (run ctx db w token c).usage = w.usage ∧
    (run ctx db w token c).stored = (emptyRows, false) := by
  simp only [run, prepared_iff, notReserved, if_false]
  exact ⟨trivial, trivial⟩

theorem after_reservation_failure (reserved : Reserved w c)
    (failed : (run ctx db w token c).stored.2 = false) :
    (run ctx db w token c).usage w.dataKey = w.usage w.dataKey + 1 ∧
    (run ctx db w token c).stored.1 = emptyRows :=
  ⟨(charged_iff ..).mpr reserved, no_partial_rows ctx db w token c failed⟩

private def sample (encoded : Bool) (writes : Nat) (calls : Calls) : Outcome :=
  let write : IndexWrite Nat :=
    ⟨⟨false, fun _ _ => true, ["city"], by decide, fun _ => false,
      ⟨["city"], by decide, fun _ => .bytes [65]⟩, encoded⟩,
      [97], ["city"], (valid_schema_iff [97] ["city"] ["city"] (by decide)).mp (by decide),
      fun _ _ => "tag", "data", writes, fun _ => 0⟩
  let issued : Token := ⟨List.replicate 64 97, (Token.valid_token_iff _).mp (by decide)⟩
  run ⟨[97], "v1", fun _ => "h"⟩ (fun _ => none) write issued calls

example : (sample false 3 {}).stages = [.entry, .authorize, .normalize, .encode] := rfl
example : (sample true 3 { reserve := false }).usage "data" = 0 := rfl
example : (sample true 3 { associatedData := false }).stages =
    [.entry, .authorize, .normalize, .encode, .identity, .tokenKey, .dataKey, .format,
      .reserve, .associatedData] := rfl
example : (sample true 3 { associatedData := false }).usage "data" = 1 := rfl
example : (sample true 3 { tags := false }).stored = (emptyRows, false) := rfl
example : (sample true 2 {}).stored = (emptyRows, false) := rfl
example : (sample true 3 {}).stored = (storedRows ["tag"], true) := rfl

end Azukari.Vault.IssueFailure
