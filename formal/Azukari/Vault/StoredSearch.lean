import Azukari.Vault.StoredRead
import Azukari.Vault.ReadConsistency

namespace Azukari.Vault.StoredSearch

open Azukari.Authorization Azukari.Record Azukari.Search
open IssueConsistency StoredRead PayloadValidation RequestConsistency AuthorizedSearch

variable {α : Type} (scope : Scope α) (p : Authorizer α String) (q : Query)
  (tag : String → List UInt8 → String) (db : Records) (src : Payloads db)
  (rt : Runtime) (nullable : String → Bool)

/-- Supply outcomes to the existing search loop. Only inspect's reached
    calls are observable, so a rejected candidate never opens its envelope. -/
def calls (id : String) : Calls :=
  let decoded := decode rt scope.schema id (db.versions id) (src.get id)
  { decryptOK := decoded.isSome, discloseOK := decoded.any (validPayload scope.fields nullable) }

def search (start : SearchCalls) :=
  runSearch (bindQuery scope p q) start
    (attempts scope p q tag db.rows (calls scope db src rt nullable))

/-- A reached candidate, after the schema and store checks. -/
def loadTrace (r : Row) : List PayloadVersion.Event :=
  let visit := inspect (bindQuery scope p q) (bindCandidate scope p q r)
    (calls scope db src rt nullable r.id)
  if Search.Event.decrypt ∈ visit.1 then
    (opening rt scope.schema r.id (db.versions r.id) (src.get r.id)).1
  else []

theorem key_requested_iff (r : Row) (key : String) :
    PayloadVersion.Event.dataKey key ∈ loadTrace scope p q db src rt nullable r ↔
      r.stored.status = .active ∧ FullSearch scope p q.field (some r.id) ∧
      (p (vaultRequest scope .resolve (some r.id))).allowed = true ∧
      (db.versions r.id).format = rt.format ∧ key = (db.versions r.id).dataKey := by
  simp [loadTrace, opening, PayloadVersion.key_requested_iff,
    decrypt_attempted_iff, calls, bindCandidate, Eligible, SearchPermitted, FullSearch,
    searchDecision, vaultRequest, and_assoc]

/-- A load error stops the visit before comparison. Only a match on the
    decoded object reaches disclosure, even when validation then fails. -/
theorem comparison_and_disclosure (r : Row) (stored : r ∈ db.rows) :
    let events := (inspect (bindQuery scope p q) (bindCandidate scope p q r)
      (calls scope db src rt nullable r.id)).1
    let opens := Opens rt scope.schema r.id (db.versions r.id) (src.get r.id)
    (Search.Event.compareField ∈ events ↔ Search.Event.decrypt ∈ events ∧ ∃ input, opens input) ∧
    (Search.Event.disclose ∈ events ↔ Search.Event.compareField ∈ events ∧
      ∃ input, opens input ∧ Matches input q) := by
  intro events opens
  obtain ⟨compare, disclose⟩ := comparison_order (bindQuery scope p q)
    (bindCandidate scope p q r) (calls scope db src rt nullable r.id)
  have compared : Search.Event.compareField ∈ events ↔
      Search.Event.decrypt ∈ events ∧ ∃ input, opens input := by
    simpa only [calls, Option.isSome_iff_exists, decode_eq_some_iff] using compare
  refine ⟨compared, disclose.trans (and_congr_right fun reached => ?_)⟩
  constructor
  · intro hit
    obtain ⟨input, ok⟩ := (compared.mp reached).2
    exact ⟨input, ok, (field_match_iff ..).mp (by rw [src.same r stored input ok.2.2.2]; exact hit)⟩
  · rintro ⟨input, ok, hit⟩
    have value := (field_match_iff ..).mpr hit
    rw [src.same r stored input ok.2.2.2] at value
    exact value

/-- Every authorized candidate must open, including false positives. Only
    an exact match needs to pass validation, including undisclosed fields. -/
def CanVisit (r : Row) : Prop :=
  Granted ((indexed scope p q tag).grants r.id) →
    ∃ input, Opens rt scope.schema r.id (db.versions r.id) (src.get r.id) input ∧
      (Matches input q → ValidPayload scope.fields nullable input)

private theorem visit_iff (unique : scope.fields.Nodup) (r : Row)
    (mem : r ∈ (indexed scope p q tag).candidates db.rows) :
    CallsSucceed (bindQuery scope p q) (bindCandidate scope p q r)
      (calls scope db src rt nullable r.id) ↔ CanVisit scope p q tag db src rt nullable r := by
  rw [same_candidate scope p q tag _ _ mem]
  have stored : r ∈ db.rows := by simp [IndexedQuery.candidates] at mem; exact mem.1
  unfold CanVisit calls
  simp only [← decode_eq_some_iff]
  cases opened : decode rt scope.schema r.id (db.versions r.id) (src.get r.id) with
  | none =>
    simp [CallsSucceed, ReachedCallsSucceed, IndexedQuery.candidate, Qualifies, Eligible, Granted]
    intro denied find grant
    rw [denied find] at grant
    contradiction
  | some input =>
    have same := src.same r stored input ((decode_eq_some_iff ..).mp opened).2.2.2
    unfold IndexedQuery.candidate
    rw [← same]
    exact visit_succeeds_iff (bindQuery scope p q) unique nullable _ (some input)

def Ready (start : SearchCalls) : Prop :=
  SearchCompletes (bindQuery scope p q) start [] ∧
    ∀ r ∈ (indexed scope p q tag).candidates db.rows, CanVisit scope p q tag db src rt nullable r

private theorem completes_iff (unique : scope.fields.Nodup) (start : SearchCalls) :
    SearchCompletes (bindQuery scope p q) start
      (attempts scope p q tag db.rows (calls scope db src rt nullable)) ↔
      Ready scope p q tag db src rt nullable start := by
  simp only [Ready, SearchCompletes, attempts, List.forall_mem_map, List.not_mem_nil,
    false_implies, forall_const, implies_true, and_true, and_assoc]
  repeat' apply and_congr_right; intro
  exact forall_congr' fun r => forall_congr' fun mem =>
    visit_iff scope p q tag db src rt nullable unique r mem

/-- A failed visit prevents full collection, even after earlier yields. -/
theorem search_failure_iff (unique : scope.fields.Nodup) (start : SearchCalls) :
    search scope p q tag db src rt nullable start = none ↔
      ¬Ready scope p q tag db src rt nullable start := by
  rw [search, search_fails_iff, completes_iff scope p q tag db src rt nullable unique start]

/-- A decryption failure or invalid matching object affects both paths.
    An invalid non-match need not be disclosed, so it is excluded here. -/
theorem unreadable_aborts (unique : scope.fields.Nodup) (start : SearchCalls)
    (r : Row) (mem : r ∈ (indexed scope p q tag).candidates db.rows)
    (grant : Granted ((indexed scope p q tag).grants r.id))
    (bad : ∀ input, Opens rt scope.schema r.id (db.versions r.id) (src.get r.id) input →
      Matches input q ∧ ¬ValidPayload scope.fields nullable input) :
    let snap : Snapshot String := ⟨r.id, r.payload, ((indexed scope p q tag).grants r.id).permissions⟩
    search scope p q tag db src rt nullable start = none ∧
      ∀ key, readStored rt scope.schema (src.get r.id) (PayloadVersion.capture db.versions snap)
        scope.fields nullable q.masks key none = ⟨none, none, true⟩ := by
  intro snap
  constructor
  · apply (search_failure_iff scope p q tag db src rt nullable unique start).mpr
    intro ready
    obtain ⟨input, opened, validate⟩ := ready.2 r mem grant
    exact (bad input opened).2 (validate (bad input opened).1)
  · intro key
    apply failed_read _ _ _ _ _ _ _ _ unique
    rintro ⟨input, opened, valid⟩
    exact (bad input opened).2 valid

open ReadConsistency History PayloadVersion

/-- Under the same runtime and Resolve decision, every emitted view is
    exactly the cache filled by a real first read. No independent success
    flag for the lazy reader or for any candidate is required. -/
theorem search_and_first_read (s : State) (payloads : Payloads s.db)
    (unique : scope.fields.Nodup) (inv : Invariant (indexed scope p q tag) s)
    (start : SearchCalls) (out : List ProjectedRecord)
    (ok : search scope p q tag s.db payloads rt nullable start = some out) :
    ∃ rows : List Row,
      (∀ r, r ∈ rows ↔ (∃ h, s.db.table h = some r) ∧ AuthorizedMatch scope p q r) ∧
      (rows.map TokenEntry.id).Pairwise (· ≤ ·) ∧ (rows.map TokenEntry.id).Nodup ∧
      out = rows.map (projectionFor scope p q) ∧
      ∀ r ∈ rows, ∀ (ctx : Lookup) (t : Token), ctx.schema = scope.schema →
        ctx.version = r.version → s.db.table (ctx.digest t) = some r → ∃ held,
          s.db.resolve ctx (readRequest scope p t) = some held ∧
          (∀ pre post batch,
            resolveBatch ctx s.db.table (pre ++ readRequest scope p t :: post) = some batch →
            (batch.map (capture s.db.versions))[pre.length]? = some held) ∧
          ∀ key, let view := projectionFor scope p q r
                 readStored rt scope.schema (payloads.get r.id) held scope.fields nullable q.masks
                   key none = ⟨view.lookup key, some view, true⟩ := by
  have ready := (completes_iff scope p q tag s.db payloads rt nullable unique start).mp
    ((run_search_iff ..).mp ok).1
  obtain ⟨rows, members, ordered, distinct, result, direct⟩ :=
    search_and_read s scope p q tag inv start (calls scope s.db payloads rt nullable) out ok
  refine ⟨rows, members, ordered, distinct, result, ?_⟩
  intro r mem ctx t schema version found
  obtain ⟨storedAt, same, active, find, grant, hit⟩ := (members r).mp mem
  have storedRow := (stored s inv r).mpr storedAt
  have tagged := inv.indexed r storedRow same active _ ready.1.2.2.1.1 _ hit
  have candidate : r ∈ (indexed scope p q tag).candidates s.db.rows := by
    simp [IndexedQuery.candidates, storedRow, active,
      show r.schema = (indexed scope p q tag).schema from same]
    exact tagged
  obtain ⟨input, opened, validate⟩ := ready.2 r candidate ⟨find, grant⟩
  have fields := payloads.same r storedRow input opened.2.2.2
  have valid := validate ((field_match_iff ..).mp (by rw [fields]; exact hit))
  obtain ⟨snap, resolved, batch, _⟩ := direct r mem ctx t schema version found
  refine ⟨capture s.db.versions snap, by simp [Records.resolve, resolved], ?_, ?_⟩
  · intro pre post records complete
    rw [List.getElem?_map, batch pre post records complete]
    rfl
  · obtain ⟨row, ⟨lookup, _⟩, _, _, rfl⟩ := (resolve_token_iff ..).mp resolved
    have eq : row = r := Option.some.inj (lookup.symm.trans found)
    subst row
    intro key
    rw [first_read_ok _ _ _ _ _ _ _ _ unique input ⟨opened, valid⟩, fields]
    rfl

/-- Couple the Issue request to the same configured store, query, and
    lookup. A committed indexed value reaches the candidate list. On this
    row the only remaining load requirements are format and key availability,
    and even those apply only when both row grants permit opening. -/
theorem issued_candidate {β : Type} (s : State) (payloads : Payloads s.db)
    (a : Attempt) (writer : β) (issuer : Authorizer β String) (caller : α)
    (storeSchema : List UInt8) (ctx : Lookup) (configured : lookupForStore a storeSchema = some ctx)
    (fresh : a.id ∉ s.db.rows.map TokenEntry.id)
    (issued : (transition s.db { asIssuer a writer issuer with write.usage := s.usage }).issued.isSome = true)
    (member : q.field ∈ a.write.indexes) (hit : a.write.req.input.get q.field = .bytes q.value) :
    let b := asIssuer a writer issuer
    let scope := scopeFor b caller
    let query := { q with indexes := b.write.indexes }
    let idx := indexed scope p query b.write.tag
    let after := (History.issue s b).db
    let objects := payloads.afterIssue (s := s) b fresh issued
    (issuer ⟨writer, .vault .issue, storeSchema, none, a.write.req.fields⟩).allowed = true ∧
    ctx.schema = idx.schema ∧ newRow b ∈ idx.candidates after.rows ∧
    (CanVisit scope p query b.write.tag after objects rt b.write.req.nullable (newRow b) ↔
      (FullSearch scope p q.field (some a.id) ∧
        (p (vaultRequest scope .resolve (some a.id))).allowed = true →
        a.format = rt.format ∧ rt.available a.write.dataKey = true)) := by
  intro b scope query idx after objects
  have spec := transition_correct s.db { b with write.usage := s.usage }
  have ready := (spec.commit_iff.mp issued).1.1
  obtain ⟨_, added, version, _⟩ := spec.publish issued
  have present : newRow b ∈ after.rows := by
    simp only [after, History.issue, Records.rows, added, List.map_cons]
    exact List.mem_cons_self
  have eq := (lookup_for_store_iff ..).mp configured
  refine ⟨by rw [eq.1]; exact ready.2.1, by rw [eq.2]; rfl, ?_, ?_⟩
  · have tagged : idx.tag idx.query.field idx.query.value ∈ (newRow b).stored.rows.tags := by
      let w := IndexedIssue.checkedWrite b.ctx s.db.table { b.write with usage := s.usage } b.token
      have inserted : w.persisted.2 = true :=
        (IndexedIssue.indexed_issue_atomic ..).1.mpr (spec.commit_iff.mp issued).2.2
      have found := (w.stored_tag_iff (w.tag q.field q.value)).mpr
        ⟨inserted, q.field, member, q.value, hit, rfl⟩
      rw [(w.committed_indexes inserted).1] at found
      exact found
    simp [IndexedQuery.candidates, present, tagged,
      show (newRow b).schema = idx.schema from rfl, show (newRow b).stored.status = .active from rfl]
  · obtain ⟨out, norm⟩ := ready.2.2.1
    have storedVersion : after.versions b.id = ⟨b.write.dataKey, b.format⟩ := version
    have object : objects.get b.id = issuedEnvelope b := by simp [objects, Payloads.afterIssue]
    unfold CanVisit
    apply forall_congr' (fun _ => ?_)
    change (∃ input, Opens rt scope.schema b.id (after.versions b.id) (objects.get b.id) input ∧
      (Matches input query → ValidPayload scope.fields b.write.req.nullable input)) ↔ _
    rw [storedVersion, object]
    exact ⟨fun ⟨_, opened, _⟩ => ⟨opened.1, opened.2.1⟩,
      fun h => ⟨b.write.req.input, ⟨h.1, h.2, rfl, rfl⟩, fun _ => norm.1⟩⟩

private def city : Query := ⟨[], ["city"], fun _ => none, "city", [65], false, none⟩
private def caller : Scope Nat := ⟨1, [97], ["city", "unit"]⟩
private def auth (allow : Bool) : Authorizer Nat String := fun req =>
  ⟨allow || req.vaultId != some "b" || req.operation == .search,
    fun f => if f == "city" then some .full else none⟩
private def inputFor (b : UInt8) (id : String) : FieldMap :=
  if id == "a" then ⟨["city"], by decide, fun _ => .bytes [65]⟩
  else ⟨["city", "unit"], by decide, fun k => if k == "city" then .bytes [b] else .other⟩

private def sample (b : UInt8) (format : Int) : Records :=
  let row (id : String) : Row :=
    ⟨id, [97], "v1", ⟨Storage.storedRows ["tag"], none⟩, field (inputFor b id)⟩
  ⟨[("second", row "b"), ("first", row "a")],
    fun id => if id == "a" then ⟨"new", 2⟩ else ⟨"old", format⟩⟩

private def objects (b : UInt8) (format : Int) : Payloads (sample b format) where
  get id := ⟨readerContext [97] id ((sample b format).versions id), some (inputFor b id)⟩
  same := by
    intro r member input eq
    cases eq
    simp [Records.rows, sample] at member
    rcases member with rfl | rfl <;> rfl

private def find (b : UInt8) (format : Int) (allow kept : Bool) :=
  search caller (auth allow) city (fun _ _ => "tag") _ (objects b format)
    ⟨2, fun k => kept || k == "new"⟩ (fun _ => false) {}

/- The second row has an invalid hidden field. A false positive may skip
    validation but cannot skip the format check or loading its historical key. -/
#guard (find 65 2 true true).isNone
#guard (find 66 2 true true).map List.length == some 1
#guard (find 66 1 true true).isNone
#guard (find 66 2 true false).isNone
#guard (find 65 1 false false).map List.length == some 1

end Azukari.Vault.StoredSearch
