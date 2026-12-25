import Azukari.Record.ReaderLifecycle
import Azukari.Vault.BatchEquivalence
import Azukari.Vault.IndexedIssue

namespace Azukari.Record.PayloadVersion

open Azukari.Authorization Azukari.Search Azukari.Storage Azukari.Vault ReaderLifecycle

/-!
The token key version selects a lookup. Each joined payload carries a separate
data key version and format. Assume the store returns those columns from the
same row as the payload. Key material and the cipher are opaque. A version
continues to denote the same key while that key is available.
-/

structure Version where
  dataKey : String
  format : Int
  deriving DecidableEq

/-- Metadata for each ID, observed only for rows present in the storage model. -/
abbrev Metadata (ι : Type) := ι → Version

variable {ι : Type}

/-- Vault::issue obtains w.dataKey from activeDataKeyVersion and format from
    the configured cipher. The fresh ID acquires both only on commit. -/
def publish [DecidableEq ι] (versions : Metadata ι) (id : ι) (format : Int)
    (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι) (token : Token) : Metadata ι :=
  if (IndexedIssue.effects ctx db w token).2.2 then
    fun k => if k = id then ⟨w.dataKey, format⟩ else versions k
  else versions

theorem versioned_issue [DecidableEq ι] (versions : Metadata ι) (id : ι) (format : Int)
    (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι) (token : Token) :
    let next := publish versions id format ctx db w token
    let usage := (IndexedIssue.effects ctx db w token).1
    (IndexedIssue.CanCommit ctx db w token → next id = ⟨w.dataKey, format⟩ ∧
      usage w.dataKey = w.usage w.dataKey + 1) ∧
    (¬IndexedIssue.CanCommit ctx db w token → next = versions) ∧
    (∀ old, old ≠ id → next old = versions old) ∧
    (∀ other, other ≠ w.dataKey → usage other = w.usage other) := by
  have ok := (IndexedIssue.indexed_issue_atomic ctx db w token).1
  refine ⟨fun commit => ⟨?_, (IndexedIssue.charged_iff ..).mpr ⟨commit.1, commit.2.1⟩⟩,
    fun failed => ?_, fun old other => ?_, fun other distinct => ?_⟩
  · simp [publish, ok.mpr commit]
  · simp [publish, ok, failed]
  · unfold publish
    split <;> simp [other]
  · rw [IndexedIssue.usage_eq]
    split
    · exact (reservation_correct w.usage w.dataKey).2.2 other distinct
    · rfl

/-- Resolving captures metadata without consulting the data key provider. -/
structure Captured (ι : Type) where
  snapshot : Snapshot ι
  stored : Version

def capture (versions : Metadata ι) (snapshot : Snapshot ι) : Captured ι :=
  ⟨snapshot, versions snapshot.id⟩

theorem issued_version_captured [DecidableEq ι] (versions : Metadata ι) (id : ι) (format : Int)
    (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι) (req : ReadRequest ι)
    (commit : IndexedIssue.CanCommit ctx db w req.token) (same : w.schema = ctx.schema)
    (grant : OperationPermitted req.policy (.resolve id)) :
    let next := publish versions id format ctx db w req.token
    let table := IndexedIssue.updatedTable ctx db w id req.token
    (resolveToken ctx table req).map (capture next) =
      some ⟨⟨id, w.payload, req.grants id⟩, ⟨w.dataKey, format⟩⟩ := by
  have ok := (IndexedIssue.indexed_issue_atomic ..).1.mpr commit
  have stored := ((versioned_issue versions id format ctx db w req.token).1 commit).1
  simp only [IndexedIssue.committed_resolves ctx db w id req ok same grant, Option.map,
    capture, stored]

inductive Event where
  | checkFormat
  | dataKey (version : String)
  | decrypt
  deriving DecidableEq

/-- VaultRecordReader::decrypt checks format compatibility before any key lookup.
    Assume formatVersion and context encoding succeed. opened represents the
    external decrypt and decoding outcome for this row. -/
def load (v : Version) (format : Int) (available : String → Bool) (opened : Bool) :
    List Event × Bool :=
  if v.format != format then ([.checkFormat], false)
  else if !available v.dataKey then ([.checkFormat, .dataKey v.dataKey], false)
  else ([.checkFormat, .dataKey v.dataKey, .decrypt], opened)

theorem key_requested_iff (v : Version) (format : Int) (available : String → Bool)
    (opened : Bool) (key : String) :
    Event.dataKey key ∈ (load v format available opened).1 ↔
      v.format = format ∧ key = v.dataKey := by
  by_cases same : v.format = format <;> cases h : available v.dataKey <;> simp [load, same, h]

theorem load_succeeds_iff (v : Version) (format : Int) (available : String → Bool)
    (opened : Bool) :
    (load v format available opened).2 = true ↔
      v.format = format ∧ available v.dataKey = true ∧ opened = true := by
  by_cases same : v.format = format <;> cases h : available v.dataKey <;> simp [load, same, h]

/-- Only the first uncached read loads a payload. This layer assumes a valid
    decoded record and successful disclosure when opening succeeds. -/
def readField (r : Captured ι) (fields : List String) (masks : String → Option Mask)
    (cache : Option Cache) (key : String) (format : Int) (available : String → Bool)
    (opened : Bool) : List Event × ReadResult :=
  let reader : Reader ι := ⟨r.snapshot, fields, masks⟩
  match cache with
  | some view => ([], read reader (some view) key none)
  | none =>
    let result := load r.stored format available opened
    (result.1, read reader none key (if result.2 then none else some .decryption))

theorem format_mismatch (r : Captured ι) (fields : List String) (masks : String → Option Mask)
    (key : String) (format : Int) (available : String → Bool) (opened : Bool)
    (wrong : r.stored.format ≠ format) :
    readField r fields masks none key format available opened =
      ([.checkFormat], ⟨none, none, true⟩) := by
  simp [readField, load, wrong, ReaderLifecycle.read]

theorem first_load (r : Captured ι) (fields : List String) (masks : String → Option Mask)
    (key : String) (format : Int) (available : String → Bool)
    (compatible : r.stored.format = format) (kept : available r.stored.dataKey = true) :
    let reader : Reader ι := ⟨r.snapshot, fields, masks⟩
    readField r fields masks none key format available true =
      ([.checkFormat, .dataKey r.stored.dataKey, .decrypt],
        ⟨expected reader key, some (projection reader), true⟩) := by
  simp [readField, load, compatible, kept, (first_read ..).1]

theorem cached_skips_load (r : Captured ι) (fields : List String) (masks : String → Option Mask)
    (view : Cache) (key : String) (format : Int) (available : String → Bool) (opened : Bool) :
    readField r fields masks (some view) key format available opened =
      ([], ⟨view.lookup key, some view, false⟩) := rfl

/-- A missing historical key cannot prevent resolution of a mixed batch or
    force the current key onto an old payload. The other reader still works. -/
theorem mixed_batch (versions : Metadata ι) (ctx : Lookup) (db : TokenTable ι)
    (a b : ReadRequest ι) (old current : Snapshot ι)
    (first : resolveToken ctx db a = some old) (second : resolveToken ctx db b = some current)
    (fields : List String) (masks : String → Option Mask) (key : String) (known : key ∈ fields)
    (format : Int) (available : String → Bool)
    (oldFormat : (versions old.id).format = format) (newFormat : (versions current.id).format = format)
    (lost : available (versions old.id).dataKey = false)
    (kept : available (versions current.id).dataKey = true) :
    let x := capture versions old
    let y := capture versions current
    (resolveBatch ctx db [a, b]).map (List.map (capture versions)) = some [x, y] ∧
    readField x fields masks none key format available true =
      ([.checkFormat, .dataKey x.stored.dataKey], ⟨none, none, true⟩) ∧
    (readField y fields masks none key format available true).2.value =
      some (discloseField (current.payload key) (current.permissions key) (masks key)) := by
  have batch := batch_equivalent ctx db [a, b]
  unfold EquivalentBatch at batch
  refine ⟨by simp [batch, List.mapM_cons, first, second], ?_, ?_⟩
  · simp [readField, capture, load, oldFormat, lost, ReaderLifecycle.read]
  · rw [first_load _ _ _ _ _ _ newFormat kept]
    simp [capture, expected, known]

private def request (byte : UInt8) (valid : Token.ValidToken (List.replicate 64 byte)) :
    ReadRequest Nat := ⟨⟨_, valid⟩, fun _ _ => true, fun _ _ => some .full⟩
private def old := request 97 ((Token.valid_token_iff _).mp (by decide))
private def current := request 98 ((Token.valid_token_iff _).mp (by decide))
private def keys : Lookup := ⟨[97], "token-1", fun t => if t = old.token then "a" else "b"⟩
private def rows : TokenTable Nat := fun h =>
  some ⟨if h == "a" then 1 else 2, [97], "token-1", ⟨storedRows [], none⟩, fun _ => .bytes [65]⟩
private def versions : Metadata Nat := fun id => ⟨if id == 1 then "old" else "new", 1⟩

example : (resolveBatch keys rows [old, current]).map (List.map fun s =>
    (readField (capture versions s) ["city"] (fun _ => none) none "city" 1 (· == "new") true).2.value) =
    some [none, some ⟨.full, .present, some [65]⟩] := rfl

example : load ⟨"old", 1⟩ 2 (fun _ => true) true = ([.checkFormat], false) := rfl
example : load ⟨"old", 1⟩ 1 (· == "new") true = ([.checkFormat, .dataKey "old"], false) := rfl
example : load ⟨"old", 1⟩ 1 (fun _ => true) true =
    ([.checkFormat, .dataKey "old", .decrypt], true) := rfl

end Azukari.Record.PayloadVersion
