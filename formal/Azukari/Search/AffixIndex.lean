import Azukari.Record.SchemaValidity
import Azukari.Record.StoredField
import Azukari.Search.SearchEligibility

namespace Azukari.Search.AffixIndex

open Azukari.Authorization

inductive Kind where
  | exact | starts | ends
  deriving DecidableEq

structure Definition where
  field : String
  kind : Kind
  lengths : List Nat

/-- The schema's ordinary field checks still apply. Each search mode gets its
    own definition, so indexing a suffix need not enable an exact lookup. -/
def Valid (fields : List String) (defs : List Definition) : Prop :=
  (defs.map fun d => (d.field, d.kind)).Nodup ∧
  ∀ d ∈ defs, d.field ∈ fields ∧
    if d.kind = .exact then d.lengths = []
    else d.lengths ≠ [] ∧ d.lengths.Nodup ∧ ∀ n ∈ d.lengths, 0 < n

/-- UTF-8 decoding is external. List Char counts code points without normalization. -/
def Longest (lengths : List Nat) (query : List Char) (n : Nat) : Prop :=
  n ∈ lengths ∧ n ≤ query.length ∧ ∀ m ∈ lengths, m ≤ query.length → m ≤ n

def Match (kind : Kind) (query value : List Char) : Prop :=
  match kind with
  | .exact => query = value
  | .starts => query <+: value
  | .ends => query <:+ value

def valid (fields : List String) (defs : List Definition) : Bool :=
  decide (defs.map fun d => (d.field, d.kind)).Nodup &&
    defs.all fun d => fields.contains d.field &&
      if d.kind = .exact then d.lengths.isEmpty
      else !d.lengths.isEmpty && decide d.lengths.Nodup && d.lengths.all (0 < ·)

theorem valid_iff (fields : List String) (defs : List Definition) :
    valid fields defs = true ↔ Valid fields defs := by
  simp [valid, Valid, List.all_eq_true, List.isEmpty_eq_false_iff, and_assoc]

def available (lengths : List Nat) (value : List Char) : List Nat :=
  lengths.filter (· ≤ value.length)

def selectLength (lengths : List Nat) (query : List Char) : Option Nat :=
  (available lengths query).max?

theorem selected_iff (lengths : List Nat) (query : List Char) (n : Nat) :
    selectLength lengths query = some n ↔ Longest lengths query n := by
  simp [selectLength, List.max?_eq_some_iff', available, Longest, and_assoc]

theorem no_index_iff (lengths : List Nat) (query : List Char) :
    selectLength lengths query = none ↔ ∀ n ∈ lengths, query.length < n := by
  simp [selectLength, List.max?_eq_none_iff, available, List.filter_eq_nil_iff]

def selectable (defs : List Definition) (kind : Kind) (query : List Char) : List String :=
  (defs.filter fun d => decide (d.kind = kind) &&
    (decide (kind = .exact) || (selectLength d.lengths query).isSome)).map Definition.field

/-- The original field-list invariant applies to each mode even when
    one field has several indexes. Exact indexes impose no length limit. -/
theorem selectable_schema {name : List UInt8} {fields : List String} {defs : List Definition}
    (base : Record.ValidSchemaName name ∧ Record.ObjectFields fields)
    (ok : Valid fields defs) (kind : Kind) (query : List Char) :
    Record.ValidSchema name fields (selectable defs kind query) := by
  refine ⟨base, ?_, ?_⟩
  · induction defs with
    | nil => simp [selectable]
    | cons d ds ih =>
      obtain ⟨fresh, tail⟩ := List.nodup_cons.mp ok.1
      have rest := ih ⟨tail, fun e mem => ok.2 e (List.mem_cons_of_mem _ mem)⟩
      unfold selectable at *
      rw [List.filter_cons]
      split
      · rename_i selected
        rw [List.map_cons, List.nodup_cons]
        refine ⟨?_, rest⟩
        intro hit
        obtain ⟨e, mem, same⟩ := List.mem_map.mp hit
        obtain ⟨inside, eligible⟩ := List.mem_filter.mp mem
        apply fresh
        simp only [Bool.and_eq_true, decide_eq_true_eq] at eligible selected
        exact List.mem_map.mpr ⟨e, inside, Prod.ext same (eligible.1.trans selected.1.symm)⟩
      · exact rest
  · intro field hit
    obtain ⟨d, mem, rfl⟩ := List.mem_map.mp hit
    exact (ok.2 d (List.mem_filter.mp mem).1).1

theorem can_start_iff (defs : List Definition) (kind : Kind) (field : String)
    (query : List Char) (allowed : Bool) (permission : Option Disclosure) :
    canStartSearch (selectable defs kind query) field allowed permission = true ↔
      (∃ d ∈ defs, d.field = field ∧ d.kind = kind ∧
        (kind = .exact ∨ ∃ n, Longest d.lengths query n)) ∧ SearchPermitted allowed permission := by
  simp [can_start_search_iff, SearchEligible, selectable, List.mem_map,
    Option.isSome_iff_exists, selected_iff, and_assoc, and_left_comm, and_comm]

def check (kind : Kind) (query value : List Char) : Bool :=
  match kind with
  | .exact => query == value
  | .starts => query.isPrefixOf value
  | .ends => query.isSuffixOf value

theorem check_iff (kind : Kind) (query value : List Char) :
    check kind query value = true ↔ Match kind query value := by
  cases kind <;> simp [check, Match, List.isPrefixOf_iff_prefix, List.isSuffixOf_iff_suffix]

/-- Decrypted strings and query are decoded as valid UTF-8. An old payload
    may not contain the field, even when the current schema requires it. -/
def storedCheck (decode : List UInt8 → List Char) (kind : Kind) (query : List Char)
    (field : Record.StoredField) : Bool :=
  field.value.any fun bytes => check kind query (decode bytes)

theorem storedCheck_iff (decode : List UInt8 → List Char) (kind : Kind)
    (query : List Char) (field : Record.StoredField) :
    storedCheck decode kind query field = true ↔
      ∃ bytes, field = .bytes bytes ∧ Match kind query (decode bytes) := by
  cases field <;> simp [storedCheck, Record.StoredField.value, check_iff]

private def piece (kind : Kind) (n : Nat) (value : List Char) : List Char :=
  match kind with
  | .exact => value
  | .starts => value.take n
  | .ends => (value.reverse.take n).reverse

/-- The schema and key are fixed. No assumption that tags are unique. -/
abbrev Tag := String → Kind → List Char → String

def issued (tag : Tag) (d : Definition) (value : List Char) : List String :=
  if d.kind = .exact then [tag d.field d.kind value]
  else (available d.lengths value).map fun n => tag d.field d.kind (piece d.kind n value)

def lookup (tag : Tag) (d : Definition) (query : List Char) : Option String :=
  if d.kind = .exact then some (tag d.field d.kind query)
  else (selectLength d.lengths query).map fun n => tag d.field d.kind (piece d.kind n query)

private theorem prefix_take {query value : List Char} {n : Nat}
    (h : query <+: value) (le : n ≤ query.length) : value.take n = query.take n := by
  obtain ⟨rest, rfl⟩ := h
  exact List.take_append_of_le_length le

private theorem matching_piece {kind : Kind} {query value : List Char} {n : Nat}
    (h : Match kind query value) (le : n ≤ query.length) :
    n ≤ value.length ∧ piece kind n value = piece kind n query := by
  cases kind with
  | exact =>
    obtain rfl : query = value := h
    exact ⟨le, rfl⟩
  | starts =>
    have pre : query <+: value := h
    exact ⟨Nat.le_trans le pre.length_le, prefix_take pre le⟩
  | ends =>
    have suf : query <:+ value := h
    exact ⟨Nat.le_trans le suf.length_le,
      congrArg List.reverse (prefix_take (List.reverse_prefix.mpr suf) (by simpa))⟩

/-- For an issued, non-null field with the same configuration, no true match
    is lost at lookup. The final check rejects collisions and shorter affix hits. -/
theorem verified_iff (tag : Tag) (d : Definition) (query value : List Char)
    (key : String) (picked : lookup tag d query = some key) :
    key ∈ issued tag d value ∧ check d.kind query value = true ↔ Match d.kind query value := by
  rw [check_iff, and_iff_right_iff_imp]
  intro h
  unfold lookup at picked
  unfold issued
  split at picked
  next exactKind =>
    simp [exactKind, Match] at h
    simp [exactKind, ← Option.some.inj picked, h]
  next affix =>
    obtain ⟨n, ok, rfl⟩ := Option.map_eq_some'.mp picked
    obtain ⟨configured, le, _⟩ := (selected_iff ..).mp ok
    obtain ⟨fits, eq⟩ := matching_piece h le
    rw [if_neg affix]
    exact List.mem_map.mpr ⟨n, List.mem_filter.mpr ⟨configured, decide_eq_true fits⟩, by rw [eq]⟩

def fieldTags (decode : List UInt8 → List Char) (tag : Tag) (d : Definition)
    (field : Record.StoredField) : List String :=
  field.value.elim [] (fun bytes => issued tag d (decode bytes))

theorem field_match_iff (decode : List UInt8 → List Char) (tag : Tag) (d : Definition)
    (query : List Char) (field : Record.StoredField)
    (key : String) (picked : lookup tag d query = some key) :
    key ∈ fieldTags decode tag d field ∧ storedCheck decode d.kind query field = true ↔
      ∃ bytes, field = .bytes bytes ∧ Match d.kind query (decode bytes) := by
  cases field with
  | nullValue | missing => simp [fieldTags, Record.StoredField.value]
  | bytes bs =>
    simpa [fieldTags, storedCheck, Record.StoredField.value] using
      verified_iff tag d query (decode bs) key picked

private def nameStart : Definition := ⟨"name", .starts, [4, 2]⟩
private def sampleTag : Tag := fun _ _ value => String.mk value

example : valid ["name"] [nameStart, ⟨"name", .exact, []⟩] = true := by decide
example : valid ["name"] [nameStart, nameStart] = false := by decide
example : valid ["name"] [⟨"name", .ends, [0]⟩] = false := by decide
example : valid ["name"] [⟨"name", .ends, [2, 2]⟩] = false := by decide
example : lookup sampleTag nameStart "田".toList = none := by decide
example : lookup sampleTag nameStart "田中太".toList = some "田中" := by decide
example : lookup sampleTag nameStart "田中太郎".toList = some "田中太郎" := by decide
example : issued sampleTag nameStart "田中次".toList = ["田中"] ∧
    check .starts "田中太".toList "田中次".toList = false := by decide
example : issued sampleTag ⟨"name", .ends, [2]⟩ "田👍🏻".toList = ["👍🏻"] := by decide
example : check .starts "👍".toList "👍🏻".toList = true := by decide

end Azukari.Search.AffixIndex
