import Azukari.Vault.TokenLookup

namespace Azukari.Vault

/-!
Vault::resolveMany on a stable store outside caller transactions. The active
token key, version and lookup snapshot stay fixed across every fetch (including
chunks). Compare the same policy outcomes per occurrence. Repeated occurrences
may have different grants. Equivalence covers results and failure, not timing.
-/

variable {ι : Type}

/-- The batch must have the same all-or-nothing outcome as individual resolves
    in input order, including each snapshot's captured permissions. -/
def EquivalentBatch (ctx : Lookup) (db : TokenTable ι) (rs : List (ReadRequest ι))
    (out : Option (List (Snapshot ι))) : Prop :=
  out = rs.mapM (resolveToken ctx db)

/-- Model the returned hash-indexed map, omitting absent rows. -/
def collect (ctx : Lookup) (db : TokenTable ι) (hashes : List String) :
    List (String × TokenEntry ι) :=
  hashes.filterMap fun h => (fetch ctx db h).map (h, ·)

def resolveBatch (ctx : Lookup) (db : TokenTable ι) (rs : List (ReadRequest ι)) :
    Option (List (Snapshot ι)) :=
  let hashes := rs.map fun r => ctx.digest r.token
  let cache := collect ctx db hashes.eraseDups
  let requests := rs.mapM fun r => (cache.lookup (ctx.digest r.token)).map (observe r)
  requests.bind resolveMany

private theorem retained (h : String) (keys seen : List String)
    (present : h ∈ keys ∨ h ∈ seen) : h ∈ List.eraseDups.loop keys seen := by
  induction keys generalizing seen with
  | nil => simpa [List.eraseDups.loop] using present
  | cons k ks ih =>
    rw [List.eraseDups.loop]
    cases found : List.elem k seen with
    | true =>
      apply ih
      rcases present with mem | old
      · rcases List.mem_cons.mp mem with rfl | tail
        · exact Or.inr (List.elem_iff.mp found)
        · exact Or.inl tail
      · exact Or.inr old
    | false =>
      apply ih
      simp only [List.mem_cons] at *
      exact present.elim (fun p => p.elim (fun e => .inr (.inl e)) Or.inl)
        (fun old => .inr (.inr old))

private theorem cache_correct (ctx : Lookup) (db : TokenTable ι) (hashes : List String)
    (h : String) :
    (collect ctx db hashes).lookup h = if h ∈ hashes then fetch ctx db h else none := by
  induction hashes with
  | nil => simp [collect]
  | cons k ks ih =>
    unfold collect at *
    by_cases eq : h = k
    · subst k
      cases hit : fetch ctx db h <;> simp [hit, ih]
    · cases hit : fetch ctx db k <;>
        simp [eq, hit, List.lookup_cons, beq_eq_false_iff_ne.mpr eq, ih]

private theorem resolve_from_cache (ctx : Lookup) (db : TokenTable ι) (keys : List String)
    (rs : List (ReadRequest ι)) (covers : ∀ r ∈ rs, ctx.digest r.token ∈ keys) :
    ((rs.mapM fun r => ((collect ctx db keys).lookup (ctx.digest r.token)).map
      (observe r)).bind resolveMany) = rs.mapM (resolveToken ctx db) := by
  induction rs with
  | nil => rfl
  | cons r rs ih =>
    have tail := ih (fun s mem => covers s (List.mem_cons_of_mem _ mem))
    simp only [List.mapM_cons, resolveToken]
    rw [cache_correct ctx db keys (ctx.digest r.token), if_pos (covers r List.mem_cons_self)]
    cases found : fetch ctx db (ctx.digest r.token) with
    | none => rfl
    | some row =>
      generalize hs : rs.mapM (fun s => ((collect ctx db keys).lookup (ctx.digest s.token)).map
        (observe s)) = rest at tail ⊢
      cases rest <;> simp [resolveMany, List.mapM_cons] at tail ⊢
      all_goals simp [← tail]

theorem batch_equivalent (ctx : Lookup) (db : TokenTable ι) (rs : List (ReadRequest ι)) :
    EquivalentBatch ctx db rs (resolveBatch ctx db rs) := by
  unfold EquivalentBatch resolveBatch
  apply resolve_from_cache
  intro r mem
  exact retained _ _ [] (Or.inl (List.mem_map_of_mem mem))

theorem failed_lookup_aborts_batch (ctx : Lookup) (db : TokenTable ι)
    (rs : List (ReadRequest ι)) {r : ReadRequest ι} (mem : r ∈ rs)
    (failed : resolveToken ctx db r = none) :
    resolveBatch ctx db rs = none := by
  have eq := batch_equivalent ctx db rs
  unfold EquivalentBatch at eq
  rw [eq]
  clear eq
  induction rs with
  | nil => contradiction
  | cons head tail ih =>
    rcases List.mem_cons.mp mem with rfl | later
    · simp [List.mapM_cons, failed]
    · simp [List.mapM_cons, ih later]

private def keys : Lookup := ⟨[97], "v1", fun _ => "h"⟩
private def table : TokenTable Nat :=
  fun _ => some ⟨1, [97], "v1", ⟨Storage.storedRows [], none⟩, fun _ => .nullValue⟩
private def read : ReadRequest Nat :=
  ⟨⟨List.replicate 64 97, (Token.valid_token_iff _).mp (by decide)⟩,
    fun _ _ => true, fun _ _ => some .full⟩

example : resolveBatch keys table [] = some [] := rfl
example : (resolveBatch keys table [read, { read with grants := fun _ _ => none }]).map
    (List.map (fun s => s.permissions "city")) = some [some .full, none] := rfl
example : resolveBatch keys table [read, { read with policy := fun _ _ => false }] = none := rfl

end Azukari.Vault
