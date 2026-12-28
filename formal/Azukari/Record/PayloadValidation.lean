import Azukari.Record.Normalize
import Azukari.Record.ReaderLifecycle
import Azukari.Search.SearchFailure

namespace Azukari.Record.PayloadValidation

open Azukari.Authorization Azukari.Search ReaderLifecycle

/-!
VaultRecordReader::decrypt must produce a JSON object. The decoder is external.
None represents an opening error, malformed JSON or a non-object. A FieldMap
contains all decoded keys, including unknown ones. Assume policy calls and masks
succeed. Schema::disclose validates the entire object before applying any grants.
-/

/-- An invalid type cannot match a string. It shares the nonmatching placeholder
    with an absent field only for comparison. Validation uses the original input. -/
def field (input : FieldMap) (k : String) : StoredField :=
  if k ∈ input.keys then
    match input.get k with
    | .bytes v => .bytes v
    | .nullValue => .nullValue
    | .other => .missing
  else .missing

def Matches (input : FieldMap) (q : Query) : Prop :=
  q.field ∈ input.keys ∧ input.get q.field = .bytes q.value

theorem field_match_iff (input : FieldMap) (q : Query) :
    ExactMatch (field input q.field) q.value ↔ Matches input q := by
  by_cases present : q.field ∈ input.keys <;> cases h : input.get q.field <;>
    simp [field, ExactMatch, Matches, present, h]

variable {ι : Type}

/-- The first uncached read at the boundary between decoding and disclosure. -/
def readDecoded (r : Reader ι) (nullable : String → Bool) (decoded : Option FieldMap)
    (key : String) : ReadResult :=
  match decoded with
  | none => ReaderLifecycle.read r none key (some .decryption)
  | some input =>
    let reader := { r with snapshot := { r.snapshot with payload := field input } }
    ReaderLifecycle.read reader none key
      (if validPayload r.fields nullable input then none else some .validation)

/-- Even an unknown requested field can populate the cache, but an invalid
    payload never does. -/
theorem cache_iff (r : Reader ι) (unique : r.fields.Nodup) (nullable : String → Bool)
    (decoded : Option FieldMap) (key : String) :
    (readDecoded r nullable decoded key).cache.isSome = true ↔
      ∃ input, decoded = some input ∧ ValidPayload r.fields nullable input := by
  cases decoded with
  | none => simp [readDecoded, ReaderLifecycle.read]
  | some input =>
    cases ok : validPayload r.fields nullable input <;>
      simp [readDecoded, ReaderLifecycle.read, ← valid_payload_iff _ unique, ok]

theorem invalid_read (r : Reader ι) (unique : r.fields.Nodup) (nullable : String → Bool)
    (input : FieldMap) (invalid : ¬ValidPayload r.fields nullable input) (key : String) :
    readDecoded r nullable (some input) key = ⟨none, none, true⟩ := by
  simp [readDecoded, valid_payload_iff _ unique, invalid, ReaderLifecycle.read]

theorem valid_read (r : Reader ι) (unique : r.fields.Nodup) (nullable : String → Bool)
    (input : FieldMap) (valid : ValidPayload r.fields nullable input)
    (key : String) (known : key ∈ r.fields) :
    readDecoded r nullable (some input) key =
      ⟨some (discloseField (field input key) (r.snapshot.permissions key) (r.masks key)),
        some (discloseRecord r.fields (field input) r.snapshot.permissions r.masks), true⟩ := by
  simp [readDecoded, valid_payload_iff _ unique, valid, (first_read ..).1, expected, known, projection]

/-- A field absent from an older object remains missing, even if the current
    schema requires it for new writes. -/
theorem older_record_missing (r : Reader ι) (unique : r.fields.Nodup) (nullable : String → Bool)
    (input : FieldMap) (valid : ValidPayload r.fields nullable input)
    (key : String) (known : key ∈ r.fields) (absent : key ∉ input.keys)
    (full : r.snapshot.permissions key = some .full) :
    (readDecoded r nullable (some input) key).value = some ⟨.full, .missing, none⟩ := by
  rw [valid_read r unique nullable input valid key known]
  simp [field, absent, full, discloseField, effectiveDisclosure, StoredField.value]

/-- An active candidate after the database join. VaultSearch checks the exact
    value before it attempts to disclose and validate the whole object. -/
def attempt (q : Query) (nullable : String → Bool) (g : RowGrants)
    (decoded : Option FieldMap) : Candidate × Calls :=
  let payload := (decoded.map field).getD (fun _ => .missing)
  (⟨false, g.searchAllowed, g.permission, g.resolveAllowed, g.permissions, payload⟩,
    { decryptOK := decoded.isSome, discloseOK := decoded.any (validPayload q.fields nullable) })

def Granted (g : RowGrants) : Prop :=
  SearchPermitted g.searchAllowed g.permission ∧ g.resolveAllowed = true

theorem visit_succeeds_iff (q : Query) (unique : q.fields.Nodup) (nullable : String → Bool)
    (g : RowGrants) (decoded : Option FieldMap) :
    let row := attempt q nullable g decoded
    CallsSucceed q row.1 row.2 ↔
      (Granted g → ∃ input, decoded = some input ∧ (Matches input q → ValidPayload q.fields nullable input)) := by
  cases decoded <;>
    simp [attempt, CallsSucceed, ReachedCallsSucceed, Qualifies, Eligible, Granted, field_match_iff, valid_payload_iff _ unique]
  simp [ExactMatch]

theorem malformed_aborts_search (q : Query) (unique : q.fields.Nodup) (nullable : String → Bool)
    (g : RowGrants) (grant : Granted g) (c : SearchCalls) (rows : Attempts)
    (member : attempt q nullable g none ∈ rows) :
    runSearch q c rows = none := by
  apply row_failure_aborts_search q c rows member
  intro ok
  obtain ⟨_, impossible, _⟩ := (visit_succeeds_iff q unique nullable g none).mp ok grant
  contradiction

/-- A matching candidate with even one invalid field stops iteration.
    Neither the requested field nor the disclosure permissions restrict validation. -/
theorem invalid_match_aborts (q : Query) (unique : q.fields.Nodup) (nullable : String → Bool)
    (g : RowGrants) (grant : Granted g) (input : FieldMap) (hit : Matches input q)
    (invalid : ¬ValidPayload q.fields nullable input) (c : SearchCalls) (rows : Attempts)
    (member : attempt q nullable g (some input) ∈ rows) :
    runSearch q c rows = none := by
  apply row_failure_aborts_search q c rows member
  intro ok
  obtain ⟨_, eq, valid⟩ := (visit_succeeds_iff q unique nullable g _).mp ok grant
  cases eq
  exact invalid (valid hit)

theorem nonmatch_skips_disclosure (q : Query) (unique : q.fields.Nodup) (nullable : String → Bool)
    (g : RowGrants) (input : FieldMap) (miss : ¬Matches input q) :
    let row := attempt q nullable g (some input)
    (inspect q row.1 row.2).2 = some false ∧ Event.disclose ∉ (inspect q row.1 row.2).1 := by
  let row := attempt q nullable g (some input)
  have skip : ¬Qualifies q row.1 := by
    simp [row, attempt, Qualifies, field_match_iff, miss]
  refine ⟨(visit_result_iff ..).mpr ⟨?_, Bool.eq_false_iff.mpr (mt (selected_iff ..).mp skip)⟩,
    fun called => skip (disclosure_after_match q row.1 row.2 called).1⟩
  exact (visit_succeeds_iff q unique nullable g _).mpr (fun _ => ⟨input, rfl, fun h => (miss h).elim⟩)

/-- Even an invalid field elsewhere in a nonmatching object cannot suppress
    a different row's result or turn a successful search into a failure. -/
theorem nonmatch_preserves_search (q : Query) (unique : q.fields.Nodup) (nullable : String → Bool)
    (g : RowGrants) (input : FieldMap) (miss : ¬Matches input q)
    (c : SearchCalls) (before after : Attempts) :
    runSearch q c (before ++ attempt q nullable g (some input) :: after) =
      runSearch q c (before ++ after) := by
  let row := attempt q nullable g (some input)
  obtain ⟨ok, skip⟩ := (visit_result_iff q row.1 row.2 false).mp
    (nonmatch_skips_disclosure q unique nullable g input miss).1
  change runSearch q c (before ++ row :: after) = _
  apply Option.eq_of_eq_some
  intro out
  simp only [run_search_iff, SearchCompletes, List.forall_mem_append, List.forall_mem_cons, ok, true_and]
  simp [searchExact, List.filter_append, skip]

theorem valid_match_disclosed (q : Query) (unique : q.fields.Nodup) (nullable : String → Bool)
    (g : RowGrants) (grant : Granted g) (input : FieldMap) (hit : Matches input q)
    (valid : ValidPayload q.fields nullable input) (c : SearchCalls) (ready : SearchCompletes q c []) :
    runSearch q c [attempt q nullable g (some input)] =
      some [discloseRecord q.fields (field input) g.permissions q.masks] := by
  have ok := (visit_succeeds_iff q unique nullable g (some input)).mpr
    (fun _ => ⟨input, rfl, fun _ => valid⟩)
  obtain ⟨outside, schema, eligible, encoded, tag, store, _⟩ := ready
  refine (run_search_iff ..).mpr ⟨⟨outside, schema, eligible, encoded, tag, store, ?_⟩, ?_⟩
  · simpa using ok
  · simp [searchExact, can_start_search_iff, eligible, selected_iff, Qualifies, Eligible, attempt,
      field_match_iff, hit, grant.1, grant.2]

/-- A matching row with the same Resolve grants produces exactly the cache
    of a deferred read. Both paths fail if any present field is invalid,
    including a field that the caller has no permission to read. -/
theorem matching_read_agrees (id : ι) (q : Query) (unique : q.fields.Nodup)
    (nullable : String → Bool) (g : RowGrants) (grant : Granted g)
    (input : FieldMap) (hit : Matches input q) (c : SearchCalls) (ready : SearchCompletes q c []) :
    let reader : Reader ι := ⟨⟨id, field input, g.permissions⟩, q.fields, q.masks⟩
    runSearch q c [attempt q nullable g (some input)] =
      (readDecoded reader nullable (some input) q.field).cache.map (fun view => [view]) := by
  by_cases valid : ValidPayload q.fields nullable input
  · rw [valid_match_disclosed q unique nullable g grant input hit valid c ready]
    simp [readDecoded, valid_payload_iff _ unique, valid, ReaderLifecycle.read, projection]
  · rw [invalid_match_aborts q unique nullable g grant input hit valid c _ List.mem_cons_self]
    simp [readDecoded, valid_payload_iff _ unique, valid, ReaderLifecycle.read]

private def query : Query := ⟨["city", "unit"], ["city"], fun _ => none, "city", [65], true, some .full⟩
private def grants : RowGrants :=
  ⟨true, some .full, true, fun k => if k == "city" then some .full else none⟩
private def older : FieldMap := ⟨["city"], by decide, fun _ => .bytes [65]⟩
private def invalidHidden (b : UInt8) : FieldMap :=
  ⟨["city", "unit"], by decide, fun k => if k == "city" then .bytes [b] else .other⟩
private def row := attempt query (fun _ => false) grants
private def reader : Reader Nat :=
  ⟨⟨1, field older, fun _ => some .full⟩, query.fields, query.masks⟩

example : (readDecoded reader (fun _ => false) (some older) "unit").value =
    some ⟨.full, .missing, none⟩ := rfl
#guard (runSearch query {} [row (some older), row (some (invalidHidden 65))]).isNone
#guard runSearch query {} [row (some older), row (some (invalidHidden 66))] ==
    some [[("city", ⟨.full, .present, some [65]⟩), ("unit", ⟨.denied, .unavailable, none⟩)]]
#guard (runSearch query {} [row none]).isNone

end Azukari.Record.PayloadValidation
