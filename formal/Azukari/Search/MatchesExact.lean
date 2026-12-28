import Azukari.Record.StoredField

namespace Azukari.Search

open Azukari.Record

/-- The final comparison in VaultSearch::search, after selecting the requested field. -/
def ExactMatch (field : StoredField) (query : List UInt8) : Prop :=
  field = .bytes query

def matchesExact (field : StoredField) (query : List UInt8) : Bool :=
  field.value == some query

theorem matches_exact_iff (field : StoredField) (query : List UInt8) :
    matchesExact field query = true ↔ ExactMatch field query := by
  cases field <;> simp [matchesExact, StoredField.value, ExactMatch]

theorem missing_never_matches (query : List UInt8) :
    matchesExact .missing query = false := rfl

theorem null_never_matches (query : List UInt8) :
    matchesExact .nullValue query = false := rfl

example : matchesExact (.bytes []) [] = true := by decide
example : matchesExact (.bytes [48, 49]) [49] = false := by decide

end Azukari.Search
