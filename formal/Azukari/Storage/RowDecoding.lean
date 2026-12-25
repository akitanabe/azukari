import Azukari.Record.PayloadVersion

namespace Azukari.Storage.RowDecoding

open Azukari.Record.PayloadVersion

/-- Values received by PdoRecordLookup after SELECT aliases and PDO conversion.
    PHP strings carry opaque bytes, including binary payloads. -/
inductive Cell where
  | bytes (value : String)
  | integer (value : Int)
  | null
  | other

structure Columns where
  id : Cell
  revokedAt : Cell
  payload : Cell
  key : Cell
  format : Cell

structure Row where
  id : String
  revokedAt : Option String
  payload : String
  version : Version

/-- Exactly the five typed columns required by VaultStore::StoredRecord. -/
def columns (r : Row) : Columns :=
  ⟨.bytes r.id, (r.revokedAt.map Cell.bytes).getD .null, .bytes r.payload,
    .bytes r.version.dataKey, .integer r.version.format⟩

private def timestamp : Cell → Option (Option String)
  | .null => some none
  | .bytes stamp => some (some stamp)
  | _ => none

def storedRecord : Columns → Option Row
  | ⟨.bytes id, stamp, .bytes value, .bytes key, .integer format⟩ =>
    (timestamp stamp).map fun atTime => ⟨id, atTime, value, ⟨key, format⟩⟩
  | _ => none

theorem round_trip (r : Row) : storedRecord (columns r) = some r := by
  cases r with
  | mk id stamp payload v => cases stamp <;> rfl

/-- The decoder never coerces a malformed column or changes the stored version. -/
theorem decode_iff (raw : Columns) (r : Row) :
    storedRecord raw = some r ↔ raw = columns r := by
  constructor
  · intro ok
    unfold storedRecord at ok
    split at ok
    · rename_i id stamp value key format
      cases parsed : timestamp stamp with
      | none => simp [parsed] at ok
      | some atTime =>
        simp [parsed] at ok
        subst r
        cases stamp <;> simp [timestamp] at parsed <;> subst atTime <;> rfl
    · contradiction
  · rintro rfl
    exact round_trip r

example : storedRecord ⟨.bytes "id", .null, .bytes "p", .bytes "k", .integer 1⟩ =
    some ⟨"id", none, "p", ⟨"k", 1⟩⟩ := rfl
example : storedRecord ⟨.bytes "id", .null, .bytes "p", .bytes "k", .bytes "1"⟩ = none := rfl

end Azukari.Storage.RowDecoding
