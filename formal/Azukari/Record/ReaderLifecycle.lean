import Azukari.Vault.TokenLookup
import Azukari.Record.DiscloseRecord

namespace Azukari.Record.ReaderLifecycle

open Azukari.Authorization Azukari.Vault

/-- Immutable request-scoped inputs to Record::read. AccessDecision captures
    the values of grants, even for PHP array entries held by reference. Assume
    a stable schema and trusted masks when loading succeeds. -/
structure Reader (ι : Type) where
  snapshot : Snapshot ι
  fields : List String
  masks : String → Option Mask

abbrev Cache := List (String × DisclosureValue)

inductive LoadFailure where
  | decryption
  | validation
  | masking

/-- A missing value here denotes an exception. A denied field still returns a
    DisclosureValue. The flag counts calls to readAll, including failed calls. -/
structure ReadResult where
  value : Option DisclosureValue
  cache : Option Cache
  attemptedLoad : Bool

variable {ι : Type}

def projection (r : Reader ι) : Cache :=
  discloseRecord r.fields r.snapshot.payload r.snapshot.permissions r.masks

def read (r : Reader ι) (cache : Option Cache) (key : String)
    (failure : Option LoadFailure) : ReadResult :=
  match cache with
  | some view => ⟨view.lookup key, some view, false⟩
  | none =>
    match failure with
    | some _ => ⟨none, none, true⟩
    | none =>
      let view := projection r
      ⟨view.lookup key, some view, true⟩

def expected (r : Reader ι) (key : String) : Option DisclosureValue :=
  if key ∈ r.fields then
    some (discloseField (r.snapshot.payload key) (r.snapshot.permissions key) (r.masks key))
  else none

private theorem lookup_projection (r : Reader ι) (key : String) :
    (projection r).lookup key = expected r key := by
  obtain ⟨snapshot, fields, masks⟩ := r
  unfold projection discloseRecord expected
  induction fields with
  | nil => simp
  | cons k ks ih =>
    by_cases same : key = k
    · simp [same]
    · simp [List.lookup_cons, beq_eq_false_iff_ne.mpr same, same, ih]

/-- A successful load populates all fields before the requested key is checked. -/
theorem first_read (r : Reader ι) (key : String) :
    read r none key none = ⟨expected r key, some (projection r), true⟩ ∧
    RecordProjectionCorrect r.fields r.snapshot.payload r.snapshot.permissions r.masks
      (projection r) := by
  exact ⟨by simp [read, lookup_projection], disclose_record_correct ..⟩

theorem captured_grants (ctx : Lookup) (db : TokenTable ι) (req : ReadRequest ι)
    (r : Reader ι) (resolved : resolveToken ctx db req = some r.snapshot) :
    r.snapshot.permissions = req.grants r.snapshot.id ∧
    RecordProjectionCorrect r.fields r.snapshot.payload (req.grants r.snapshot.id)
      r.masks (projection r) := by
  obtain ⟨row, _, _, _, eq⟩ := (resolve_token_iff ..).mp resolved
  have grants : r.snapshot.permissions = req.grants r.snapshot.id := by rw [← eq]
  exact ⟨grants, by rw [← grants]; exact disclose_record_correct ..⟩

/-- Two decisions for one token can differ. Each deferred read must use
    that occurrence's grant on the same stored payload. -/
theorem separate_grants (ctx : Lookup) (db : TokenTable ι) (a b : ReadRequest ι)
    (same : b.token = a.token) (first second : Reader ι)
    (ha : resolveToken ctx db a = some first.snapshot)
    (hb : resolveToken ctx db b = some second.snapshot)
    (key : String) (ka : key ∈ first.fields) (kb : key ∈ second.fields) :
    let id := first.snapshot.id
    let field := first.snapshot.payload key
    (read first none key none).value = some (discloseField field (a.grants id key) (first.masks key)) ∧
    (read second none key none).value = some (discloseField field (b.grants id key) (second.masks key)) := by
  obtain ⟨x, ⟨hx, _⟩, _, _, sa⟩ := (resolve_token_iff ..).mp ha
  obtain ⟨y, ⟨hy, _⟩, _, _, sb⟩ := (resolve_token_iff ..).mp hb
  rw [same, hx] at hy
  cases hy
  rw [(first_read first key).1, (first_read second key).1]
  simp [expected, ka, kb, ← sa, ← sb]

/-- Subsequent reads, including reads of other fields, bypass decryption and masks. -/
theorem cached_read (r : Reader ι) (view : Cache) (key : String) (failure : Option LoadFailure) :
    read r (some view) key failure = ⟨view.lookup key, some view, false⟩ := rfl

theorem subsequent_read (r : Reader ι) (first next : String) (failure : Option LoadFailure) :
    read r (read r none first none).cache next failure =
      ⟨expected r next, some (projection r), false⟩ := by
  simp [read, lookup_projection]

theorem unknown_field_retains_cache (r : Reader ι) (key : String) (absent : key ∉ r.fields)
    (failure : Option LoadFailure) :
    read r none key none = ⟨none, some (projection r), true⟩ ∧
    read r (some (projection r)) key failure = ⟨none, some (projection r), false⟩ := by
  simp [read, lookup_projection, expected, absent]

theorem load_failure_allows_retry (r : Reader ι) (key : String) (failure : LoadFailure) :
    read r none key (some failure) = ⟨none, none, true⟩ ∧
    read r (read r none key (some failure)).cache key none =
      ⟨expected r key, some (projection r), true⟩ :=
  ⟨rfl, (first_read r key).1⟩

/-- The joined lookup for this hash after the mutation commits. -/
def updatedTable (db : TokenTable ι) (hash : String) (row : TokenEntry ι)
    (updated : StoredToken) : TokenTable ι :=
  fun k => if k = hash then
    if updated.status = .missing then none else some { row with stored := updated }
  else db k

/-- On serialized calls with the same lookup context, revocation or erasure
    blocks a fresh resolution even with new grants. A held reader can still
    perform its first read if the captured payload, keys and masks remain usable. -/
theorem held_reader_after_mutation (ctx : Lookup) (db : TokenTable ι) (req next : ReadRequest ι)
    (same : next.token = req.token) (r : Reader ι) (resolved : resolveToken ctx db req = some r.snapshot)
    (row : TokenEntry ι) (found : db (ctx.digest req.token) = some row)
    (action : Mutation) (p : Policy ι) (stamp writes : Nat)
    (committed : (mutate row.id row.stored action p stamp writes).2 = true)
    (key : String) (known : key ∈ r.fields) :
    let updated := (mutate row.id row.stored action p stamp writes).1
    resolveToken ctx (updatedTable db (ctx.digest req.token) row updated) next = none ∧
    (read r none key none).value =
      some (discloseField (row.payload key) (req.grants row.id key) (r.masks key)) := by
  obtain ⟨old, ⟨atHash, _, _, _⟩, _, _, captured⟩ := (resolve_token_iff ..).mp resolved
  rw [found] at atHash
  cases atHash
  constructor
  · let updated := (mutate row.id row.stored action p stamp writes).1
    have blocked : resolve updated.status true () = none :=
      committed_mutation_blocks_resolve row.id row.stored action p stamp writes committed [] true ()
    cases h : resolveToken ctx (updatedTable db (ctx.digest req.token) row updated) next with
    | none => rfl
    | some snapshot =>
      obtain ⟨fresh, ⟨lookup, _, _, _⟩, active, _, _⟩ := (resolve_token_iff ..).mp h
      simp only [updatedTable, same, if_true] at lookup
      split at lookup
      · contradiction
      · cases lookup
        change updated.status = .active at active
        rw [active] at blocked
        contradiction
  · rw [(first_read r key).1]
    simp [expected, known, ← captured]

private def exampleReader : Reader Nat :=
  ⟨⟨1, fun _ => .bytes [65], fun _ => some .full⟩, ["city"], fun _ => none⟩

example : (read exampleReader none "city" none).value = some ⟨.full, .present, some [65]⟩ := rfl
example : (read exampleReader none "city" (some .decryption)).cache = none := rfl

end Azukari.Record.ReaderLifecycle
