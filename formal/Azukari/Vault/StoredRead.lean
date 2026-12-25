import Azukari.Vault.History
import Azukari.Record.PayloadValidation

namespace Azukari.Vault.StoredRead

open Azukari.Authorization Azukari.Record Azukari.Search
open IssueConsistency PayloadVersion PayloadValidation ReaderLifecycle RequestConsistency

/-!
PayloadContext's logical fields after the fixed "payload" domain separator.
Assume faithful context encoding, stable key material per version and an
authenticated cipher. The cipher and JSON codec are external. The same
snapshot supplies the envelope and version columns to both read paths.
Authorizer calls and masks are assumed to return normally here.
-/
structure Context where
  id : String
  schema : List UInt8
  format : Int
  dataKey : String
  deriving DecidableEq

def writerContext (a : Attempt) : Context :=
  ⟨a.id, a.write.schema, a.format, a.write.dataKey⟩

def readerContext (schema : List UInt8) (id : String) (v : Version) : Context :=
  ⟨id, schema, v.format, v.dataKey⟩

/-- Under the original context, none covers an opening error or a failure
    to decode a JSON object. Some still allows invalid and unknown fields. -/
structure Envelope where
  original : Context
  decoded : Option FieldMap

structure Runtime where
  format : Int
  available : String → Bool

variable (rt : Runtime) (schema : List UInt8) (id : String) (v : Version) (e : Envelope)

def opening :=
  load v rt.format rt.available (decide (readerContext schema id v = e.original) && e.decoded.isSome)

def decode : Option FieldMap :=
  if (opening rt schema id v e).2 then e.decoded else none

def Opens (input : FieldMap) : Prop :=
  v.format = rt.format ∧ rt.available v.dataKey = true ∧
    readerContext schema id v = e.original ∧ e.decoded = some input

theorem decode_eq_some_iff (input : FieldMap) :
    decode rt schema id v e = some input ↔ Opens rt schema id v e input := by
  unfold decode
  split
  next ok =>
    simp only [opening, load_succeeds_iff, Bool.and_eq_true, decide_eq_true_eq] at ok
    simp [Opens, ok.1, ok.2.1, ok.2.2.1]
  next failed =>
    refine iff_of_false (by simp) ?_
    rintro ⟨format, kept, same, decoded⟩
    exact failed (by simp [opening, load_succeeds_iff, format, kept, same, decoded])

variable (c : Captured String) (fields : List String) (nullable : String → Bool)
  (masks : String → Option Mask) (key : String)

/-- The deferred record retains its version and permissions across retries.
    A filled cache bypasses the provider, cipher and validation. -/
def readStored (cache : Option Cache) : ReadResult :=
  let r : Reader String := ⟨c.snapshot, fields, masks⟩
  match cache with
  | some view => read r (some view) key none
  | none => readDecoded r nullable (decode rt schema c.snapshot.id c.stored e) key

def Readable (input : FieldMap) : Prop :=
  Opens rt schema c.snapshot.id c.stored e input ∧ ValidPayload fields nullable input

theorem first_cache_iff (unique : fields.Nodup) :
    (readStored rt schema e c fields nullable masks key none).cache.isSome = true ↔
      ∃ input, Readable rt schema e c fields nullable input := by
  simp only [readStored, cache_iff (⟨c.snapshot, fields, masks⟩ : Reader String) unique, decode_eq_some_iff, Readable]

theorem failed_read (unique : fields.Nodup)
    (bad : ¬∃ input, Readable rt schema e c fields nullable input) :
    readStored rt schema e c fields nullable masks key none = ⟨none, none, true⟩ := by
  simp only [readStored]
  cases opened : decode rt schema c.snapshot.id c.stored e with
  | none => rfl
  | some input =>
    exact invalid_read _ unique _ input
      (fun valid => bad ⟨input, (decode_eq_some_iff ..).mp opened, valid⟩) key

theorem first_read_ok (unique : fields.Nodup) (input : FieldMap)
    (ok : Readable rt schema e c fields nullable input) :
    let view := discloseRecord fields (field input) c.snapshot.permissions masks
    readStored rt schema e c fields nullable masks key none =
      ⟨view.lookup key, some view, true⟩ := by
  simp only [readStored, (decode_eq_some_iff ..).mpr ok.1, readDecoded,
    (valid_payload_iff _ unique _ _).mpr ok.2, if_true]
  rfl

theorem cached_read (view : Cache) :
    readStored rt schema e c fields nullable masks key (some view) =
      ⟨view.lookup key, some view, false⟩ := rfl

/-- The encoder and decoder preserve the keys and values of normalized
    input. Field order in JSON is immaterial to field lookup. -/
def issuedEnvelope (a : Attempt) : Envelope :=
  ⟨writerContext a, some a.write.req.input⟩

private theorem normalized_fields (w : IndexWrite String) (out : List (String × FieldInput))
    (norm : Normalized w.req.fields w.req.nullable w.req.input out) :
    field w.req.input = w.payload := by
  have accepted := (normalize_iff _ w.req.unique _ _ _).mpr norm
  rw [norm.2.2] at accepted
  funext k
  simp only [IndexWrite.payload, accepted, Option.getD_some, field]
  by_cases member : k ∈ w.req.fields
  · rw [if_pos (norm.2.1 member), IndexWrite.lookup_fields _ member]
    cases w.req.input.get k <;> rfl
  · have absent : k ∉ w.req.input.keys := fun h => member (norm.1.1 h)
    have missing : (w.req.fields.map (fun f => (f, w.req.input.get f))).lookup k = none := by
      apply List.lookup_eq_none_iff.mpr
      intro pair mem
      obtain ⟨f, present, rfl⟩ := List.mem_map.mp mem
      exact bne_iff_ne.mpr (fun eq => member (eq.symm ▸ present))
    rw [if_neg absent, missing]

/-- With the same schema and token provider, successful issue supplies both
    the exact context and a valid object for a newly authorized reader.
    Compatibility and historical key availability are checked at read time. -/
theorem issued_read {α : Type} (s : History.State) (a : Attempt) (ctx : Lookup)
    (storeSchema : List UInt8) (configured : lookupForStore a storeSchema = some ctx)
    (issued : (transition s.db { a with write.usage := s.usage }).issued.isSome = true)
    (caller : α) (p : Authorizer α String)
    (grant : (p ⟨caller, .vault .resolve, a.write.schema, some a.id, a.write.req.fields⟩).allowed = true)
    (compatible : a.format = rt.format) (kept : rt.available a.write.dataKey = true) :
    let scope : Scope α := ⟨caller, a.write.schema, a.write.req.fields⟩
    let decision := p (vaultRequest scope .resolve (some a.id))
    let view := discloseRecord scope.fields a.write.payload decision.fields masks
    ∃ held, (History.issue s a).db.resolve ctx (readRequest scope p a.token) = some held ∧
      readerContext scope.schema held.snapshot.id held.stored = writerContext a ∧
      readStored rt scope.schema (issuedEnvelope a) held scope.fields a.write.req.nullable masks key
        none = ⟨view.lookup key, some view, true⟩ := by
  intro scope decision view
  obtain ⟨out, norm⟩ :=
    ((transition_correct s.db { a with write.usage := s.usage }).commit_iff.mp issued).1.1.2.2.1
  refine ⟨_, History.issued_lookup s a ctx storeSchema configured issued caller p grant, rfl, ?_⟩
  rw [first_read_ok _ _ _ _ _ _ _ _ a.write.req.unique a.write.req.input
    ⟨⟨compatible, kept, rfl, rfl⟩, norm.1⟩, normalized_fields a.write out norm]

private def original : Envelope :=
  ⟨⟨"a", [97], 2, "old"⟩, some ⟨["city"], by decide, fun _ => .bytes [65]⟩⟩
private def held : Captured String :=
  ⟨⟨"a", fun _ => .bytes [65], fun _ => some .full⟩, ⟨"old", 2⟩⟩
private def loadCity (version : Int) (available : Bool) :=
  readStored ⟨version, fun k => k == "old" && available⟩ [97] original held
    ["city"] (fun _ => false) (fun _ => none) "city"

#guard (loadCity 1 true none).cache.isNone
#guard (loadCity 2 false none).cache.isNone
#guard (decode ⟨2, fun _ => true⟩ [97] "b" held.stored original).isNone
#guard (decode ⟨2, fun _ => true⟩ [98] "a" held.stored original).isNone
#guard (decode ⟨2, fun _ => true⟩ [97] "a" ⟨"new", 2⟩ original).isNone
#guard (loadCity 2 true (loadCity 2 false none).cache).value == some ⟨.full, .present, some [65]⟩
#guard !(loadCity 2 false (loadCity 2 true none).cache).attemptedLoad

end Azukari.Vault.StoredRead
