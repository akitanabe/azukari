import Azukari.Record.ReaderLifecycle
import Azukari.Vault.TokenAnchor

namespace Azukari.Record.ReferenceKey

open Azukari.Authorization.RequestConsistency Azukari.Search Azukari.Vault
open ReaderLifecycle TokenAnchor

variable (name : List UInt8) (fields indexes : List String) (nullable : String → Bool)

/-- The application owns uniqueness and referential integrity in its business database. -/
def ValidReference (key : Option String) : Prop :=
  ∀ field, key = some field → field ∈ fields ∧ nullable field = false

def accepts (key : Option String) : Bool :=
  validSchema name fields indexes && match key with
  | none => true
  | some field => fields.contains field && !nullable field

theorem accepts_iff (unique : fields.Nodup) (key : Option String) :
    accepts name fields indexes nullable key = true ↔
      ValidSchema name fields indexes ∧ ValidReference fields nullable key := by
  cases key <;> simp [accepts, valid_schema_iff _ _ _ unique, ValidReference, and_assoc]

variable {fields nullable} {field : String}

theorem normalized_reference (unique : fields.Nodup)
    (valid : ValidReference fields nullable (some field))
    (input : FieldMap) {out : List (String × FieldInput)}
    (ok : normalize fields nullable (some input) = some out) :
    field ∈ input.keys ∧ ∃ bytes, input.get field = .bytes bytes ∧ (field, .bytes bytes) ∈ out := by
  obtain ⟨known, required⟩ := valid field rfl
  obtain ⟨⟨_, values⟩, allFields, rfl⟩ := (normalize_iff _ unique _ _ _).mp ok
  have present := allFields known
  have value := values field present
  obtain ⟨bytes, eq⟩ : ∃ bytes, input.get field = .bytes bytes := by
    simpa [ValidField, required] using value
  exact ⟨present, bytes, eq, List.mem_map.mpr ⟨field, known, by simp [eq]⟩⟩

theorem committed_reference {ι : Type} (w : IndexWrite ι)
    (valid : ValidReference w.req.fields w.req.nullable (some field))
    (ok : w.persisted.2 = true) :
    ∃ bytes, w.req.input.get field = .bytes bytes ∧ w.payload field = .bytes bytes ∧
      ((field, bytes) ∈ indexEntries w.indexes w.payload ↔ field ∈ w.indexes) := by
  obtain ⟨out, norm⟩ := (w.persisted_atomic.1.mp ok).1.2.2.1
  obtain ⟨_, bytes, input, _⟩ := normalized_reference w.req.unique valid w.req.input
    ((normalize_iff _ w.req.unique _ _ out).mpr norm)
  refine ⟨bytes, input, (w.committed_value ok (valid field rfl).1 bytes).mpr input, ?_⟩
  rw [(w.committed_indexes ok).2.2]
  simp [input]

theorem invalid_reference_blocks_issue (s : Scope String) (unique : s.fields.Nodup)
    (valid : ValidReference s.fields nullable (some field))
    (input : FieldMap) (bad : field ∉ input.keys ∨ input.get field = .nullValue)
    (vault : Authorizer String String) (db : Anchors) (permits : Permissions) (id : String)
    (encoded persisted : Bool) :
    let accepted := (normalize s.fields nullable (some input)).isSome && encoded
    issue (policy s vault) accepted persisted = none ∧
    issueWithAnchor db s vault permits id accepted persisted = none := by
  cases ok : normalize s.fields nullable (some input) with
  | none => simp [issueWithAnchor, issue, ok]
  | some out =>
    obtain ⟨present, bytes, value, _⟩ := normalized_reference unique valid input ok
    simp [present, value] at bad

variable {ι : Type}

/-- Only the outer none represents PHP null. A failed read throws, and a denied
    field still has a DisclosureValue. Both retain the ordinary reader's cache rules. -/
def reference (r : Reader ι) (cache : Option Cache) (key : Option String)
    (failure : Option LoadFailure) : Option ReadResult :=
  key.map fun k => read r cache k failure

theorem reference_null_iff (r : Reader ι) (cache : Option Cache) (key : Option String)
    (failure : Option LoadFailure) : reference r cache key failure = none ↔ key = none := by
  simp [reference]

theorem reference_read (r : Reader ι) (cache : Option Cache) (key : String)
    (failure : Option LoadFailure) :
    reference r cache (some key) failure = some (read r cache key failure) := rfl

/-- Search preloads the same projection that a successful first read would cache. -/
theorem reference_disclosure (r : Reader ι) (known : field ∈ r.fields)
    (failure : Option LoadFailure) :
    let value := discloseField (r.snapshot.payload field) (r.snapshot.permissions field) (r.masks field)
    reference r none (some field) none = some ⟨some value, some (projection r), true⟩ ∧
    reference r (some (projection r)) (some field) failure =
      some ⟨some value, some (projection r), false⟩ := by
  have cached := subsequent_read r field field failure
  rw [(first_read ..).1] at cached
  simp [reference_read, (first_read ..).1, cached, expected, known]

/-- A later snapshot can bar the token through either revocation path.
    A held fragment still needs usable keys and masks for its first read. -/
theorem after_revocation (ctx : Lookup) (req next : ReadRequest String)
    (same : next.token = req.token) (links : String → Option String)
    (before after : Anchors) (old current : History.State)
    (r : Reader String) (known : field ∈ r.fields)
    (captured : resolveToken ctx (readTable before links old) req = some r.snapshot)
    (row : IndexedQuery.Row) (found : current.db.table (ctx.digest req.token) = some row)
    (inactive : row.stored.status = .revoked ∨
      ∃ id, links row.id = some id ∧ after id ≠ .active)
    (batch : List (ReadRequest String)) (member : next ∈ batch) (q : IndexedQuery) :
    resolveToken ctx (readTable after links current) next = none ∧
    resolveBatch ctx (readTable after links current) batch = none ∧
    row ∉ q.candidates (current.db.rows.filter (visible after links)) ∧
    reference r none (some field) none =
      some ⟨some (discloseField (r.snapshot.payload field)
        (req.grants r.snapshot.id field) (r.masks field)), some (projection r), true⟩ := by
  have hidden : visible after links row = false := by
    rcases inactive with revoked | ⟨id, bound, stopped⟩
    · simp [visible, effective_active_iff, revoked]
    · simp [visible, effective_active_iff, bound, stopped]
  have failed : resolveToken ctx (readTable after links current) next = none := by
    simp [resolveToken, fetch, readTable, same, found, hidden]
  refine ⟨failed, failed_lookup_aborts_batch _ _ _ member failed, ?_, ?_⟩
  · simp [IndexedQuery.candidates, hidden]
  · rw [← (captured_grants _ _ _ _ captured).1]
    exact (reference_disclosure r known none).1

example : accepts [97] ["id", "phone"] ["phone"] (fun _ => false) (some "id") = true := rfl
example : accepts [97] ["phone"] [] (fun _ => false) (some "id") = false := rfl
example : accepts [97] ["id"] [] (fun _ => true) (some "id") = false := rfl
example : accepts [97] ["id"] [] (fun _ => true) none = true := rfl
example : accepts [97] [] [] (fun _ => false) none = false := rfl
example : accepts [97] [""] [""] (fun _ => false) (some "") = true := rfl

private def sample : Reader Nat :=
  ⟨⟨1, fun _ => .bytes [65], fun _ => some .masked⟩, ["id"], fun _ => some (fun _ => [42])⟩

example : (reference sample none (some "id") none).bind ReadResult.value =
    some ⟨.masked, .present, some [42]⟩ := rfl
example :
    let legacy : Reader Nat := ⟨⟨1, fun _ => .missing, fun _ => some .full⟩, ["id"], fun _ => none⟩
    (reference legacy none (some "id") none).bind ReadResult.value =
      some ⟨.full, .missing, none⟩ := rfl
example : (reference { sample with masks := fun _ => none } none (some "id") none).bind
    ReadResult.value = some ⟨.denied, .unavailable, none⟩ := rfl
example : reference sample none none (some .decryption) = none := rfl

end Azukari.Record.ReferenceKey
