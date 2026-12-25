import Azukari.Authorization.CanSearch

namespace Azukari.Search

open Azukari.Authorization

/-- For a candidate of an already authorized schema, may VaultSearch decrypt the row?
    The two authorization inputs describe policy outcomes, not calls to the policy. -/
def Eligible (revoked : Bool) (rowSearch : Prop) (resolveAllowed : Bool) : Prop :=
  revoked = false ∧ rowSearch ∧ resolveAllowed = true

def canDecryptCandidate (revoked searchAllowed resolveAllowed : Bool) : Bool :=
  if revoked || !searchAllowed then false else resolveAllowed

theorem can_decrypt_candidate_iff (revoked allowed : Bool)
    (permission : Option Disclosure) (resolveAllowed : Bool) :
    canDecryptCandidate revoked (canSearch allowed permission) resolveAllowed = true ↔
      Eligible revoked (SearchPermitted allowed permission) resolveAllowed := by
  unfold Eligible
  rw [← can_search_iff]
  cases revoked <;> cases canSearch allowed permission <;> simp [canDecryptCandidate]

theorem revoked_cannot_decrypt (searchAllowed resolveAllowed : Bool) :
    canDecryptCandidate true searchAllowed resolveAllowed = false := rfl

theorem denied_resolve_cannot_decrypt (revoked searchAllowed : Bool) :
    canDecryptCandidate revoked searchAllowed false = false := by
  simp [canDecryptCandidate]

example : canDecryptCandidate false (canSearch true (some .full)) true = true := by decide
example : canDecryptCandidate false (canSearch true (some .masked)) true = false := by decide

end Azukari.Search
