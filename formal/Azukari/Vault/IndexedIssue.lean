import Azukari.Vault.TokenLookup

namespace Azukari.Vault.IndexedIssue

open Azukari.Authorization Azukari.Record Azukari.Search Azukari.Storage Azukari.Token

/-!
Vault::issue with a fresh record ID and a possibly occupied token hash. Assume
serialized calls and the global UNIQUE constraint on vault_tokens.token_hash.
The table includes revoked tokens and tokens outside this schema or key version.
The effects on rows, status and candidates describe only the attempted new ID.
-/

variable {ι : Type} (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι) (token : Token)

/-- A reservation alone does not entitle the writer to return a token. -/
def CanCommit : Prop :=
  ReadyToReserve w.req ∧ w.usage w.dataKey < attemptLimit ∧
  db (ctx.digest token) = none ∧ w.tags.length + 2 ≤ w.writes

/-- PdoVaultStore::insert writes the token first. Assume a duplicate hash makes
    that INSERT fail with zero successful statements. Otherwise w.writes gives
    the number of statements that can succeed. The uniqueness check happens
    during insertion, after the independent reservation. -/
def checkedWrite : IndexWrite ι :=
  { w with writes := if (db (ctx.digest token)).isSome then 0 else w.writes }

def effects : Usage × Rows × Bool :=
  let actual := checkedWrite ctx db w token
  persistIssue actual.req actual.dataKey actual.tags actual.writes actual.usage

def updatedTable (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι) (id : ι)
    (token : Token) : TokenTable ι :=
  registerIssue ctx db (checkedWrite ctx db w token) id token

/-- The index, lookup and lifecycle models observe the same persistence result. -/
theorem persisted_eq :
    (checkedWrite ctx db w token).persisted = (effects ctx db w token).2 := rfl

theorem charged_iff :
    (effects ctx db w token).1 w.dataKey = w.usage w.dataKey + 1 ↔
      ReadyToReserve w.req ∧ w.usage w.dataKey < attemptLimit :=
  (issue_effects w.req w.dataKey w.tags (checkedWrite ctx db w token).writes w.usage).1

theorem usage_eq :
    (effects ctx db w token).1 =
      if readyToReserve w.req then (reserveAttempt w.usage w.dataKey).1 else w.usage := by
  cases ready : readyToReserve w.req <;> simp [effects, checkedWrite, persistIssue, ready, reserveAndInsert]

theorem indexed_issue_atomic :
    Atomic emptyRows (storedRows w.tags) (CanCommit ctx db w token) (effects ctx db w token).2 := by
  have atomic := (checkedWrite ctx db w token).persisted_atomic
  rw [persisted_eq] at atomic
  cases old : db (ctx.digest token) <;> simpa [CanCommit, checkedWrite, old] using atomic

theorem active_iff :
    (checkedWrite ctx db w token).initialToken.status = .active ↔ CanCommit ctx db w token := by
  rw [IndexWrite.initial_token_status, IndexWrite.initial_status_eq, persisted_eq,
    ← (indexed_issue_atomic ctx db w token).1]
  cases (effects ctx db w token).2.2 <;> simp

theorem stored_tag_iff (t : String) :
    t ∈ (effects ctx db w token).2.1.tags ↔ CanCommit ctx db w token ∧ w.TagFor t := by
  rw [← persisted_eq, IndexWrite.stored_tag_iff, persisted_eq, (indexed_issue_atomic ctx db w token).1]
  rfl

/-- A failed attempt leaves all old rows intact and adds no searchable record. -/
theorem failed_issue (id : ι) (failed : (effects ctx db w token).2.2 = false) :
    let actual := checkedWrite ctx db w token
    updatedTable ctx db w id token = db ∧ (effects ctx db w token).2.1 = emptyRows ∧
    actual.initialStatus = .missing ∧ ∀ q g, actual.candidates actual.initialStatus q g = [] := by
  have rejected : (checkedWrite ctx db w token).persisted.2 = false := failed
  refine ⟨?_, (indexed_issue_atomic ctx db w token).2.2 failed, ?_, fun q g =>
    IndexWrite.failed_issue_not_searchable _ q g rejected⟩
  · funext hash
    simp [updatedTable, registerIssue, rejected]
  · simp [IndexWrite.initial_status_eq, rejected]

theorem duplicate_rejected (id : ι) (taken : db (ctx.digest token) ≠ none) :
    let actual := checkedWrite ctx db w token
    (effects ctx db w token).2 = (emptyRows, false) ∧ updatedTable ctx db w id token = db ∧
    actual.initialStatus = .missing ∧ ∀ q g, actual.candidates actual.initialStatus q g = [] := by
  have failed : (effects ctx db w token).2.2 = false := by
    apply Bool.eq_false_iff.mpr
    intro ok
    exact taken ((indexed_issue_atomic ctx db w token).1.mp ok).2.2.1
  obtain ⟨unchanged, empty, rest⟩ := failed_issue ctx db w token id failed
  exact ⟨Prod.ext empty failed, unchanged, rest⟩

theorem duplicate_preserves_search (id : ι) (taken : db (ctx.digest token) ≠ none)
    (q : Query) (g : RowGrants) (before after : List Candidate) :
    let actual := checkedWrite ctx db w token
    searchExact q (before ++ actual.candidates actual.initialStatus q g ++ after) =
      searchExact q (before ++ after) := by
  simp only [(duplicate_rejected ctx db w token id taken).2.2.2 q g, List.append_nil]

theorem committed_resolves (id : ι) (req : ReadRequest ι)
    (ok : (effects ctx db w req.token).2.2 = true) (same : w.schema = ctx.schema)
    (grant : OperationPermitted req.policy (.resolve id)) :
    resolveToken ctx (updatedTable ctx db w id req.token) req =
      some ⟨id, w.payload, req.grants id⟩ := by
  have fresh := ((indexed_issue_atomic ctx db w req.token).1.mp ok).2.2.1
  exact issued_token_resolves ctx db (checkedWrite ctx db w req.token) id req ok same fresh grant

theorem committed_match_found (q : Query) (g : RowGrants)
    (ok : (effects ctx db w token).2.2 = true)
    (fields : q.fields = w.req.fields) (indexes : q.indexes = w.indexes)
    (schema : SearchEligible q.indexes q.field q.searchAllowed q.permission)
    (row : SearchPermitted g.searchAllowed g.permission) (allowed : g.resolveAllowed = true)
    (value : w.req.input.get q.field = .bytes q.value) :
    let actual := checkedWrite ctx db w token
    searchExact q (actual.candidates actual.initialStatus q g) =
      some [discloseRecord w.req.fields w.payload g.permissions q.masks] :=
  (checkedWrite ctx db w token).issued_match_found q g ok fields indexes schema row allowed value

private def sample (used : Nat) : IndexWrite Nat :=
  ⟨⟨false, fun _ _ => true, ["city"], by decide, fun _ => false,
    ⟨["city"], by decide, fun _ => .bytes [65]⟩, true⟩,
    [97], ["city"], (valid_schema_iff _ _ _ (by decide)).mp (by decide),
    fun _ _ => "tag", "key", 3, fun _ => used⟩

private def keys : Lookup := ⟨[97], "v1", fun _ => "h"⟩
private def issued : Token := ⟨List.replicate 64 97, (valid_token_iff _).mp (by decide)⟩
private def empty : TokenTable Nat := fun _ => none
private def occupied := updatedTable keys empty (sample 0) 1 issued

example : (effects keys empty (sample 0) issued).2 = (storedRows ["tag"], true) := rfl
example : (effects keys occupied (sample 1) issued).2 = (emptyRows, false) := rfl
example : (effects keys occupied (sample 1) issued).1 "key" = 2 := rfl
example : (effects keys occupied (sample attemptLimit) issued).1 "key" = attemptLimit := rfl
example : (effects { keys with version := "v2" } occupied (sample 1) issued).2.2 = false := rfl
example : ((updatedTable keys occupied (sample 1) 2 issued) "h").map TokenEntry.id = some 1 := rfl

end Azukari.Vault.IndexedIssue
