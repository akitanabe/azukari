import Azukari.Search.IndexSelection
import Azukari.Vault.Issue

namespace Azukari.Search

open Azukari.Record Azukari.Storage Azukari.Vault

/-- One fresh identity in Vault::issue with exact indexes only. The tag
    function fixes the schema and index key. Assume deterministic tag generation
    on encodable records and a faithful payload round trip. A rejected insert
    counts as a write failure. -/
structure IndexWrite (ι : Type) where
  req : IssueInput ι
  schema : List UInt8
  indexes : List String
  valid : ValidSchema schema req.fields indexes
  tag : String → List UInt8 → String
  dataKey : String
  writes : Nat
  usage : Usage

namespace IndexWrite

variable {ι : Type} (w : IndexWrite ι)

/-- A stored tag must originate from a configured string in the issued input.
    Different entries may produce the same tag. -/
def TagFor (t : String) : Prop :=
  ∃ f ∈ w.indexes, ∃ v, w.req.input.get f = .bytes v ∧ w.tag f v = t

def payload (f : String) : StoredField :=
  let values := (normalize w.req.fields w.req.nullable (some w.req.input)).getD []
  match values.lookup f with
  | some (.bytes v) => .bytes v
  | some .nullValue => .nullValue
  | _ => .missing

def tags : List String :=
  (indexEntries w.indexes w.payload).map fun (f, v) => w.tag f v

def persisted : Rows × Bool :=
  (persistIssue w.req w.dataKey w.tags w.writes w.usage).2

theorem persisted_atomic :
    Atomic emptyRows (storedRows w.tags)
      (ReadyToReserve w.req ∧ w.usage w.dataKey < attemptLimit ∧ w.tags.length + 2 ≤ w.writes)
      w.persisted := by
  simpa only [and_assoc, persisted] using
    (issue_effects w.req w.dataKey w.tags w.writes w.usage).2

theorem lookup_fields (get : String → FieldInput) {fields : List String}
    {f : String} (member : f ∈ fields) :
    (fields.map (fun k => (k, get k))).lookup f = some (get f) := by
  induction fields with
  | nil => contradiction
  | cons k ks ih =>
    by_cases h : f = k
    · simp [h]
    · simp [List.lookup_cons, beq_eq_false_iff_ne.mpr h, ih ((List.mem_cons.mp member).resolve_left h)]

theorem committed_value (ok : w.persisted.2 = true) {f : String} (hf : f ∈ w.req.fields)
    (v : List UInt8) : w.payload f = .bytes v ↔ w.req.input.get f = .bytes v := by
  obtain ⟨out, norm⟩ := (w.persisted_atomic.1.mp ok).1.2.2.1
  have accepted := (normalize_iff _ w.req.unique _ _ out).mpr norm
  rw [norm.2.2] at accepted
  simp only [payload, accepted, Option.getD_some, lookup_fields _ hf]
  cases w.req.input.get f <;> simp

theorem stored_tag_iff (t : String) :
    t ∈ w.persisted.1.tags ↔ w.persisted.2 = true ∧ w.TagFor t := by
  obtain ⟨_, stored, rolledBack⟩ := w.persisted_atomic
  cases ok : w.persisted.2 with
  | false => simp [rolledBack ok, emptyRows]
  | true =>
    simp only [stored ok, storedRows, tags, List.mem_map, true_and]
    constructor
    · rintro ⟨⟨f, v⟩, entry, eq⟩
      obtain ⟨hf, value⟩ := (index_entry_iff ..).mp entry
      exact ⟨f, hf, v, (w.committed_value ok (w.valid.2.2 hf) v).mp value, eq⟩
    · rintro ⟨f, hf, v, value, eq⟩
      exact ⟨(f, v), (index_entry_iff ..).mpr
        ⟨hf, (w.committed_value ok (w.valid.2.2 hf) v).mpr value⟩, eq⟩

/-- The transaction persists the ordered entries exactly once per indexed
    non-null field, even when a string is empty. -/
theorem committed_indexes (ok : w.persisted.2 = true) :
    w.persisted.1 = storedRows w.tags ∧
    ((indexEntries w.indexes w.payload).map Prod.fst).Nodup ∧
    ∀ f v, (f, v) ∈ indexEntries w.indexes w.payload ↔
      f ∈ w.indexes ∧ w.req.input.get f = .bytes v := by
  refine ⟨w.persisted_atomic.2.1 ok, no_duplicate_index_fields w.valid _, ?_⟩
  intro f v
  rw [index_entry_iff, Indexable]
  exact and_congr_right fun hf => w.committed_value ok (w.valid.2.2 hf) v

private def sample (writes : Nat) : IndexWrite Nat :=
  ⟨⟨false, fun _ _ => true, ["city", "unit"], by decide, fun _ => true,
    ⟨["unit", "city"], by decide, fun f => if f == "unit" then .nullValue else .bytes []⟩,
    true⟩, [97], ["city", "unit"], (valid_schema_iff _ _ _ (by decide)).mp (by decide),
    fun f _ => f, "key", writes, fun _ => 0⟩

example : (sample 3).persisted = (storedRows ["city"], true) := rfl
example : (sample 2).persisted = (emptyRows, false) := rfl

end IndexWrite
end Azukari.Search
