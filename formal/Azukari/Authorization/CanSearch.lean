/-!
# Azukari.Authorization.CanSearch

[English](CanSearch.md) · [日本語](CanSearch.ja.md)
-/

namespace Azukari.Authorization

inductive Disclosure where
  | full
  | masked
  | denied
  deriving DecidableEq

/-- Only the requested field's Search permission matters. -/
def SearchPermitted (allowed : Bool) (field : Option Disclosure) : Prop :=
  allowed = true ∧ field = some .full

/-- Model of VaultSearch::canSearch after authorization and field lookup. -/
def canSearch (allowed : Bool) (field : Option Disclosure) : Bool :=
  allowed && (field == some .full)

theorem can_search_iff (allowed : Bool) (field : Option Disclosure) :
    canSearch allowed field = true ↔ SearchPermitted allowed field := by
  unfold SearchPermitted
  cases field with
  | none => cases allowed <;> decide
  | some d => cases allowed <;> cases d <;> decide

theorem denied_operation_cannot_search (field : Option Disclosure) :
    canSearch false field = false := by
  simp [canSearch]

theorem masked_cannot_search (allowed : Bool) :
    canSearch allowed (some .masked) = false := by
  cases allowed <;> decide

theorem denied_field_cannot_search (allowed : Bool) :
    canSearch allowed (some .denied) = false := by
  cases allowed <;> decide

theorem unspecified_cannot_search (allowed : Bool) :
    canSearch allowed none = false := by
  cases allowed <;> decide

example : canSearch true (some .full) = true := by decide

end Azukari.Authorization
