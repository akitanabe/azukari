import Azukari.Authorization.CanSearch

namespace Azukari.Search

open Azukari.Authorization

/-- VaultSearch::search checks the configured fields and the schema-level decision
    before fetching any candidates, even when no record matches. -/
def SearchEligible (indexes : List String) (field : String)
    (allowed : Bool) (permission : Option Disclosure) : Prop :=
  field ∈ indexes ∧ SearchPermitted allowed permission

def canStartSearch (indexes : List String) (field : String)
    (allowed : Bool) (permission : Option Disclosure) : Bool :=
  indexes.contains field && canSearch allowed permission

theorem can_start_search_iff (indexes : List String) (field : String)
    (allowed : Bool) (permission : Option Disclosure) :
    canStartSearch indexes field allowed permission = true ↔
      SearchEligible indexes field allowed permission := by
  simp [canStartSearch, SearchEligible, can_search_iff]

theorem unindexed_rejected {indexes : List String} {field : String}
    (h : field ∉ indexes) (allowed : Bool) (permission : Option Disclosure) :
    canStartSearch indexes field allowed permission = false := by
  simp [canStartSearch, h]

example : canStartSearch ["city"] "city" true (some .full) = true := by decide
example : canStartSearch ["city"] "City" true (some .full) = false := by decide

end Azukari.Search
