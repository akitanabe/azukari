import Azukari.Vault.IssueFailure
import Azukari.Record.PayloadVersion
import Azukari.Search.SearchCompleteness

namespace Azukari.Vault.IssueConsistency

open Azukari.Authorization Azukari.Record Azukari.Search Azukari.Storage
open IssueFailure PayloadVersion

/-!
One serialized Vault::issue with a fresh internal ID. As in IndexedIssue,
token hashes are unique but the attempted hash may already be taken. The
initial usage is write.usage. Assume definite commit or rollback and stable
keys. As in SearchCompleteness, assume the cipher supports the stored format
and all data keys required for the search are available.
Resolve captures the stored versions before decryption, as in PayloadVersion.
-/

/-- Lookup and exact search observe the same joined records, including
    revoked rows. Version metadata is meaningful only for stored IDs. -/
structure Records where
  entries : List (String × IndexedQuery.Row)
  versions : Metadata String

def Records.table (db : Records) : TokenTable String := fun hash => db.entries.lookup hash
def Records.rows (db : Records) := db.entries.map Prod.snd

/-- A constructed Vault has one schema for writes and lookups. The token
    provider selects the active version and digest independently of it. -/
structure Attempt where
  tokenVersion : String
  digest : Token → String
  write : IndexWrite String
  token : Token
  id : String
  format : Int
  calls : IssueFailure.Calls := {}

def Attempt.ctx (a : Attempt) : Lookup :=
  ⟨a.write.schema, a.tokenVersion, a.digest⟩

/-- The schema check shared by Vault and VaultSearch constructors. The store
    supplies the schema name used for row selection. Other constructor checks
    (index support, keys and connection settings) are separate contracts. -/
def lookupForStore (a : Attempt) (storeSchema : List UInt8) : Option Lookup :=
  if storeSchema == a.write.schema then some ⟨storeSchema, a.tokenVersion, a.digest⟩ else none

theorem lookup_for_store_iff (a : Attempt) (storeSchema : List UInt8) (ctx : Lookup) :
    lookupForStore a storeSchema = some ctx ↔ storeSchema = a.write.schema ∧ ctx = a.ctx := by
  by_cases same : storeSchema = a.write.schema
  · simp [lookupForStore, same, Attempt.ctx, eq_comm]
  · simp [lookupForStore, beq_eq_false_iff_ne.mpr same, same]

structure Result where
  records : Records
  usage : Usage
  issued : Option Token

variable (db : Records) (a : Attempt)

/-- A successful insertion publishes one active record with every configured
    tag. Its token key version and payload metadata have different sources. -/
def newRow (a : Attempt) : IndexedQuery.Row :=
  ⟨a.id, a.write.schema, a.ctx.version, ⟨storedRows a.write.tags, none⟩, a.write.payload⟩

structure Consistent (result : Result) : Prop where
  commit_iff : result.issued.isSome = true ↔
    Reserved a.write a.calls ∧ PayloadReady a.write a.calls ∧
      IndexedIssue.CanCommit a.ctx db.table a.write a.token
  uncharged : ¬Reserved a.write a.calls → result.usage = a.write.usage
  charged : Reserved a.write a.calls →
    result.usage a.write.dataKey = a.write.usage a.write.dataKey + 1
  other_keys : ∀ k, k ≠ a.write.dataKey → result.usage k = a.write.usage k
  rollback : result.issued = none → result.records = db
  publish : result.issued.isSome = true →
    result.issued = some a.token ∧
    result.records.entries = (a.ctx.digest a.token, newRow a) :: db.entries ∧
    result.records.versions a.id = ⟨a.write.dataKey, a.format⟩ ∧
    ∀ old, old ≠ a.id → result.records.versions old = db.versions old

/-- The actual execution determines both publication and usage. An early
    failure can consume a reservation even when insert is never reached. -/
def transition : Result :=
  let outcome := IssueFailure.run a.ctx db.table a.write a.token a.calls
  if outcome.stored.2 then
    let row : IndexedQuery.Row :=
      ⟨a.id, a.write.schema, a.ctx.version, ⟨outcome.stored.1, none⟩, a.write.payload⟩
    let versions := fun id =>
      if id = a.id then ⟨a.write.dataKey, a.format⟩ else db.versions id
    ⟨⟨(a.ctx.digest a.token, row) :: db.entries, versions⟩, outcome.usage, some a.token⟩
  else ⟨db, outcome.usage, none⟩

theorem transition_correct : Consistent db a (transition db a) := by
  let outcome := IssueFailure.run a.ctx db.table a.write a.token a.calls
  have atomic := issue_atomic a.ctx db.table a.write a.token a.calls
  have usage : (transition db a).usage = outcome.usage := by
    simp only [transition]
    split <;> rfl
  constructor
  · rw [← atomic.1]
    simp only [transition]
    split <;> simp [*]
  · intro h
    rw [usage]
    exact (before_reservation_failure a.ctx db.table a.write a.token a.calls h).1
  · intro h
    rw [usage]
    exact (IssueFailure.charged_iff ..).mpr h
  · intro k hk
    rw [usage]
    exact other_keys_unchanged a.ctx db.table a.write a.token a.calls k hk
  · simp only [transition]
    split <;> simp
  · simp only [transition]
    split
    · rename_i success
      simp +contextual [newRow, atomic.2.1 success]
    · simp

/-- Even a hash belonging to a revoked row or another schema is occupied.
    Its previous lookup result may be a perfectly valid reader. -/
theorem collision_rejected (taken : db.table (a.ctx.digest a.token) ≠ none) :
    (transition db a).issued = none := by
  cases h : (transition db a).issued with
  | none => rfl
  | some t =>
    obtain ⟨_, _, _, _, free, _⟩ := (transition_correct db a).commit_iff.mp (by rw [h]; rfl)
    exact (taken free).elim

def Records.resolve (before : Records) (ctx : Lookup) (req : ReadRequest String) :=
  (resolveToken ctx before.table req).map (capture before.versions)

def Records.search (before : Records) (s : IndexedQuery) :=
  searchExact s.query ((s.candidates before.rows).map s.candidate)

/-- Failure leaves no partial rows for the attempted ID in the store itself.
    The joined views alone would not detect an orphaned token or tag. -/
theorem failed_storage (failed : (transition db a).issued = none) :
    (IssueFailure.run a.ctx db.table a.write a.token a.calls).stored = (emptyRows, false) ∧
    (transition db a).records = db := by
  have spec := transition_correct db a
  have rejected : (IssueFailure.run a.ctx db.table a.write a.token a.calls).stored.2 = false := by
    apply Bool.eq_false_iff.mpr
    intro persisted
    have ok := spec.commit_iff.mpr ((issue_atomic ..).1.mp persisted)
    simp [failed] at ok
  exact ⟨Prod.ext (no_partial_rows _ _ _ _ _ rejected) rejected, spec.rollback failed⟩

/-- With the same later inputs and policy, every previous read and every
    search has its old result. No assumption that the attempted hash was free. -/
theorem failed_observations (failed : (transition db a).issued = none)
    (ctx : Lookup) (req : ReadRequest String) (s : IndexedQuery) :
    let after := (transition db a).records
    after.resolve ctx req = db.resolve ctx req ∧ after.search s = db.search s := by
  rw [(failed_storage db a failed).2]
  exact ⟨rfl, rfl⟩

private theorem committed_write (ok : (transition db a).issued.isSome = true) :
    let actual := IndexedIssue.checkedWrite a.ctx db.table a.write a.token
    actual.persisted.2 = true ∧
      (⟨a.id, actual.schema, a.ctx.version, actual.initialToken, actual.payload⟩ :
        IndexedQuery.Row) = newRow a := by
  have commit := ((transition_correct db a).commit_iff.mp ok).2.2
  have atomic := IndexedIssue.indexed_issue_atomic a.ctx db.table a.write a.token
  have inserted := atomic.1.mpr commit
  refine ⟨inserted, ?_⟩
  rw [IndexWrite.initialToken, IndexedIssue.persisted_eq, atomic.2.1 inserted]
  rfl

def ViewsAgree (after : Records) : Prop :=
  after.table = IndexedIssue.updatedTable a.ctx db.table a.write a.id a.token ∧
  after.versions = publish db.versions a.id a.format a.ctx db.table a.write a.token

private theorem committed_views (ok : (transition db a).issued.isSome = true) :
    ViewsAgree db a (transition db a).records := by
  have spec := transition_correct db a
  have commit := (spec.commit_iff.mp ok).2.2
  obtain ⟨inserted, row⟩ := committed_write db a ok
  obtain ⟨_, entries, current, previous⟩ := spec.publish ok
  constructor
  · funext k
    by_cases same : k = a.ctx.digest a.token
    · subst k
      simp [IndexedIssue.updatedTable, registerIssue, inserted, commit.2.2.1, row]
      simp [Records.table, entries]
    · rw [IndexedIssue.updatedTable, other_hash_unchanged _ _ _ _ _ _ same]
      simp [Records.table, entries, List.lookup_cons, beq_eq_false_iff_ne.mpr same]
  · rw [IndexedIssue.persisted_eq] at inserted
    funext id
    by_cases same : id = a.id
    · subst id
      simp [publish, inserted, current]
    · simp [publish, inserted, same, previous id same]

/-- Once insert is attempted, both successful writes and rollbacks agree with
    IndexedIssue and PayloadVersion. Earlier failures may have a sufficient
    write budget, so those models alone cannot determine their final state. -/
theorem insertion_views
    (attempted : Stage.insert ∈ (IssueFailure.run a.ctx db.table a.write a.token a.calls).stages) :
    ViewsAgree db a (transition db a).records := by
  cases h : (transition db a).issued with
  | some t => exact committed_views db a (by rw [h]; rfl)
  | none =>
    have spec := transition_correct db a
    obtain ⟨reserved, ready⟩ := (insert_attempted_iff ..).mp attempted
    have refused : ¬IndexedIssue.CanCommit a.ctx db.table a.write a.token := by
      intro commit
      have ok := spec.commit_iff.mpr ⟨reserved, ready, commit⟩
      simp [h] at ok
    have rejected := Bool.eq_false_iff.mpr (mt (IndexedIssue.indexed_issue_atomic ..).1.mp refused)
    rw [spec.rollback h]
    exact ⟨(IndexedIssue.failed_issue _ _ _ _ _ rejected).1.symm,
      ((versioned_issue ..).2.1 refused).symm⟩

theorem committed_resolve (ok : (transition db a).issued.isSome = true)
    (req : ReadRequest String) (same : req.token = a.token)
    (grant : OperationPermitted req.policy (.resolve a.id)) :
    (transition db a).records.resolve a.ctx req =
      some ⟨⟨a.id, a.write.payload, req.grants a.id⟩, ⟨a.write.dataKey, a.format⟩⟩ := by
  have commit := ((transition_correct db a).commit_iff.mp ok).2.2
  obtain ⟨table, versions⟩ := committed_views db a ok
  rw [Records.resolve, table, versions, ← same]
  rw [← same] at commit
  exact issued_version_captured db.versions a.id a.format a.ctx db.table a.write req commit rfl grant

/-- Success cannot overwrite an earlier row, its tags or its payload metadata.
    The ID is fresh, even if the attempted token hash conflicts. -/
theorem existing_record (hash : String) (old : IndexedQuery.Row)
    (stored : db.table hash = some old) (fresh : old.id ≠ a.id) :
    let after := (transition db a).records
    after.table hash = some old ∧ after.versions old.id = db.versions old.id := by
  cases result : (transition db a).issued with
  | none =>
    rw [(transition_correct db a).rollback result]
    exact ⟨stored, rfl⟩
  | some t =>
    have ok : (transition db a).issued.isSome = true := by rw [result]; rfl
    have spec := transition_correct db a
    obtain ⟨_, _, _, _, unoccupied, _⟩ := spec.commit_iff.mp ok
    have distinct : hash ≠ a.ctx.digest a.token := by
      rintro rfl
      rw [unoccupied] at stored
      contradiction
    refine ⟨?_, (spec.publish ok).2.2.2 old.id fresh⟩
    rw [(committed_views db a ok).1, IndexedIssue.updatedTable,
      other_hash_unchanged _ _ _ _ _ _ distinct, stored]

theorem preserve_indexes (s : IndexedQuery)
    (unique : (db.rows.map TokenEntry.id).Nodup)
    (fresh : a.id ∉ db.rows.map TokenEntry.id)
    (complete : ∀ r ∈ db.rows, s.Indexed r)
    (config : a.write.schema = s.schema →
      a.write.indexes = s.query.indexes ∧ a.write.tag = s.tag) :
    let after := (transition db a).records
    (after.rows.map TokenEntry.id).Nodup ∧ ∀ r ∈ after.rows, s.Indexed r := by
  intro after
  have spec := transition_correct db a
  cases result : (transition db a).issued with
  | none =>
    unfold after
    rw [spec.rollback result]
    exact ⟨unique, complete⟩
  | some t =>
    have ok : (transition db a).issued.isSome = true := by rw [result]; rfl
    obtain ⟨inserted, row⟩ := committed_write db a ok
    have indexed : s.Indexed (newRow a) := by
      intro same
      obtain ⟨indexes, key⟩ := config same
      have h := s.issued_indexed _ a.id a.ctx.version inserted indexes key
      rw [row] at h
      exact h same
    have rows : after.rows = newRow a :: db.rows := by
      simp only [after, Records.rows, (spec.publish ok).2.1, List.map_cons]
    rw [rows, List.map_cons]
    exact ⟨List.nodup_cons.mpr ⟨fresh, unique⟩, List.forall_mem_cons.mpr ⟨indexed, complete⟩⟩

/-- With complete prior indexes and the same index configuration, the
    authorized search returns all and only the permitted matches in ID
    order, once each. This includes older matches even on a failed issue. -/
theorem search_after_issue (s : IndexedQuery)
    (unique : (db.rows.map TokenEntry.id).Nodup)
    (fresh : a.id ∉ db.rows.map TokenEntry.id)
    (complete : ∀ r ∈ db.rows, s.Indexed r)
    (indexes : a.write.indexes = s.query.indexes) (key : a.write.tag = s.tag)
    (allowed : SearchEligible s.query.indexes s.query.field s.query.searchAllowed s.query.permission) :
    let after := (transition db a).records
    ∃ out, s.CompleteResult after.rows out ∧ after.search s = some out := by
  obtain ⟨ids, indexed⟩ := preserve_indexes db a s unique fresh complete (fun _ => ⟨indexes, key⟩)
  exact s.search_complete _ ids indexed allowed

private def sample : Attempt :=
  let write : IndexWrite String :=
    ⟨⟨false, fun _ _ => true, ["city"], by decide, fun _ => false,
      ⟨["city"], by decide, fun _ => .bytes [65]⟩, true⟩,
      [97], ["city"], (valid_schema_iff [97] ["city"] ["city"] (by decide)).mp (by decide),
      fun _ _ => "tag", "data-2", 3, fun k => if k = "data-1" then 1 else 0⟩
  let token : Token := ⟨List.replicate 64 97, (Token.valid_token_iff _).mp (by decide)⟩
  ⟨"v1", (fun _ => "new"), write, token, "a", 2, {}⟩

example : lookupForStore sample [98] = none := rfl
example : lookupForStore sample [97] = some sample.ctx := rfl

/-- Both matching records use the same payload format with distinct data keys. -/
private def before : Records :=
  ⟨[("old", ⟨"b", [97], "v1", ⟨storedRows ["tag"], none⟩, fun _ => .bytes [65]⟩)],
    fun _ => ⟨"data-1", 2⟩⟩

private def query : IndexedQuery :=
  ⟨[97], ⟨["city"], ["city"], fun _ => none, "city", [65], true, some .full⟩,
    fun _ _ => "tag", fun _ => ⟨true, some .full, true, fun _ => some .full⟩⟩

example :
    let result := transition before { sample with calls := { reserve := false } }
    result.records = before ∧ result.usage "data-2" = 0 := ⟨rfl, rfl⟩

/-- Even with enough writes and a free hash, encryption can fail after reservation. -/
example :
    let result := transition before { sample with calls := { encrypt := false } }
    result.issued = none ∧ result.records = before ∧ result.usage "data-2" = 1 :=
  ⟨rfl, rfl, rfl⟩

/-- The token and payload statements succeed but the last tag cannot be inserted. -/
example :
    let result := transition before { sample with write.writes := 2 }
    result.records = before ∧ result.usage "data-2" = 1 := ⟨rfl, rfl⟩

example :
    let attempt := { sample with digest := fun _ => "old" }
    let result := transition before attempt
    let req : ReadRequest String := ⟨attempt.token, fun _ _ => true, fun _ _ => some .full⟩
    result.issued = none ∧ result.usage "data-2" = 1 ∧
      (result.records.resolve attempt.ctx req).map (·.snapshot.id) = some "b" := ⟨rfl, rfl, rfl⟩

example :
    let result := transition before sample
    result.issued = some sample.token ∧ result.records.versions "a" = ⟨"data-2", 2⟩ ∧
      result.records.versions "b" = ⟨"data-1", 2⟩ ∧
      (query.hits result.records.rows).map TokenEntry.id = ["a", "b"] := by
  refine ⟨rfl, rfl, rfl, ?_⟩
  let inserted : IndexedQuery.Row :=
    ⟨"a", [97], "v1", ⟨storedRows ["tag"], none⟩, sample.write.payload⟩
  change (query.hits (inserted :: before.rows)).map TokenEntry.id = ["a", "b"]
  simp [IndexedQuery.hits, IndexedQuery.candidates, query, before, Records.rows, inserted,
    StoredToken.status, storedRows, List.mergeSort, List.merge]
  rfl

example :
    let after := (transition before sample).records
    ∃ out, query.CompleteResult after.rows out ∧ after.search query = some out := by
  apply search_after_issue before sample query (by decide) (by decide) _ rfl rfl
    ⟨List.mem_cons_self, rfl, rfl⟩
  intro r member
  simp [Records.rows, before] at member
  subst r
  intro _ _ _ _ _ _
  exact List.mem_cons_self

end Azukari.Vault.IssueConsistency
