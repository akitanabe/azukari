import Azukari.Record.ReaderLifecycle

namespace Azukari.Record.SchemaSnapshot

open Azukari.Authorization Azukari.Search Azukari.Vault

/-- A PHP array entry may refer to a variable in caller state σ. An ordinary
    value is a constant function. Array keys and their order are fixed.
    Index entries project the exact fields of the immutable definitions.
    Capturing a mask fixes the chosen closure. Changes to state inside the
    closure are outside this model. -/
structure Inputs (σ : Type) where
  nullable : List (String × (σ → Bool))
  masks : List (String × (σ → Mask))
  indexes : List (σ → String)

structure Values where
  nullable : List (String × Bool)
  masks : List (String × Mask)
  indexes : List String

def Values.fields (v : Values) := v.nullable.map Prod.fst
def Values.allowsNull (v : Values) (key : String) := (v.nullable.lookup key).getD false

variable {σ : Type} (src : Inputs σ) (initial later : σ)

/-- The three arrays as observed at a particular time. -/
def observe (state : σ) : Values :=
  ⟨src.nullable.map (fun (k, flag) => (k, flag state)),
   src.masks.map (fun (k, mask) => (k, mask state)),
   src.indexes.map (fun field => field state)⟩

/-- Schema::__construct copies each element by value, preserving its key. -/
def capture : Inputs σ :=
  ⟨src.nullable.map (fun (k, flag) => (k, fun _ => flag initial)),
   src.masks.map (fun (k, mask) => (k, fun _ => mask initial)),
   src.indexes.map (fun field _ => field initial)⟩

theorem snapshot_fixed :
    observe (capture src initial) later = observe src initial := by
  simp [capture, observe, List.map_map, Function.comp_def]

theorem remains_valid (name : List UInt8) (unique : (observe src initial).fields.Nodup)
    (accepted : validSchema name (observe src initial).fields (observe src initial).indexes = true) :
    let saved := observe (capture src initial) later
    ValidSchema name saved.fields saved.indexes := by
  rw [snapshot_fixed]
  exact (valid_schema_iff _ _ _ unique).mp accepted

/-- Issuance must use the original required fields and nullability rules. -/
theorem normalize_at_issue (unique : (observe src initial).fields.Nodup)
    (input : FieldMap) (out : List (String × FieldInput)) :
    let saved := observe (capture src initial) later
    let original := observe src initial
    normalize saved.fields saved.allowsNull (some input) = some out ↔
      Normalized original.fields original.allowsNull input out := by
  rw [snapshot_fixed]
  exact normalize_iff _ unique _ input out

/-- Issuance and search use the same validated list, even after reassignment. -/
theorem index_selection_and_search (atIssue atSearch : σ) (payload : String → StoredField) (field : String)
    (allowed : Bool) (grant : Option Disclosure) :
    let writer := observe (capture src initial) atIssue
    let search := observe (capture src initial) atSearch
    let original := observe src initial
    (indexEntries writer.indexes payload).map Prod.fst =
      original.indexes.filter (fun k => (payload k).value.isSome) ∧
    (canStartSearch search.indexes field allowed grant = true ↔
      SearchEligible original.indexes field allowed grant) := by
  rw [snapshot_fixed, snapshot_fixed]
  exact ⟨indexed_fields .., can_start_search_iff ..⟩

/-- A deferred first read uses the original mask and the Resolve grant. -/
theorem first_read_mask {ι : Type} (row : Snapshot ι) (key : String)
    (known : key ∈ (observe src initial).fields) :
    let saved := observe (capture src initial) later
    let reader : ReaderLifecycle.Reader ι := ⟨row, saved.fields, saved.masks.lookup⟩
    (ReaderLifecycle.read reader none key none).value =
      some (discloseField (row.payload key) (row.permissions key)
        ((observe src initial).masks.lookup key)) := by
  rw [snapshot_fixed]
  dsimp only
  rw [(ReaderLifecycle.first_read ..).1]
  simp [ReaderLifecycle.expected, known]

private def sample : Inputs Bool :=
  ⟨[("city", id), ("street", fun _ => false)],
   [("city", fun changed value => if changed then value else [42])],
   [fun changed => if changed then "street" else "city"]⟩

example : (observe sample true).indexes = ["street"] := rfl
example : (observe (capture sample false) true).indexes = ["city"] := rfl
example : (observe (capture sample false) true).allowsNull "city" = false := rfl
example :
    let row : Snapshot Nat := ⟨1, fun _ => .bytes [65], fun _ => some .masked⟩
    let saved := observe (capture sample false) true
    (ReaderLifecycle.read ⟨row, saved.fields, saved.masks.lookup⟩ none "city" none).value =
      some ⟨.masked, .present, some [42]⟩ := rfl

end Azukari.Record.SchemaSnapshot
