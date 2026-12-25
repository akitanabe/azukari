import Azukari.Authorization.RequestConsistency
import Azukari.Vault.BatchEquivalence

namespace Azukari.Vault.BatchAuthorization

open Azukari.Authorization Azukari.Authorization.RequestConsistency

/-!
Vault::resolveMany after the transaction guard and successful key and store
calls. As in BatchEquivalence, each fetch observes the same lookup snapshot.
A missing hash in the returned map is observed at its input position.
-/

/-- Each occurrence has its own policy outcome, even for repeated tokens.
    If the authorizer throws, its decision is unused. -/
structure Occurrence (α ι : Type) where
  token : Token
  authorizer : Authorizer α ι
  returned : Bool := true

variable {α ι : Type} (s : Scope α) (ctx : Lookup) (db : TokenTable ι)

def request (x : Occurrence α ι) := readRequest s x.authorizer x.token

/-- The trace includes calls that throw. Missing and revoked tokens never
    reach the authorizer. Each returned reader captures the same decision. -/
def visit (x : Occurrence α ι) : List (AccessRequest α ι) × Option (Snapshot ι) :=
  match fetch ctx db (ctx.digest x.token) with
  | none => ([], none)
  | some row =>
    if row.stored.status != .active then ([], none) else
    let a := vaultRequest s .resolve (some row.id)
    let d := x.authorizer a
    ([a], if x.returned && d.allowed then some ⟨row.id, row.payload, d.fields⟩ else none)

def walk : List (Occurrence α ι) → List (AccessRequest α ι) × Option (List (Snapshot ι))
  | [] => ([], some [])
  | x :: xs =>
    let head := visit s ctx db x
    match head.2 with
    | none => (head.1, none)
    | some reader =>
      let rest := walk xs
      (head.1 ++ rest.1, rest.2.map (reader :: ·))

private theorem visit_iff (x : Occurrence α ι) (out : Snapshot ι) :
    (visit s ctx db x).2 = some out ↔
      x.returned = true ∧ resolveToken ctx db (request s x) = some out := by
  rw [resolve_token_iff]
  simp only [visit, ← lookup_iff, request, readRequest, OperationPermitted, policy]
  cases hit : fetch ctx db (ctx.digest x.token) with
  | none => simp
  | some row =>
    cases active : row.stored.status <;> simp [active, and_assoc]

private theorem cons_iff (x : Occurrence α ι) (xs : List (Occurrence α ι))
    (out : List (Snapshot ι)) :
    (walk s ctx db (x :: xs)).2 = some out ↔
      ∃ v, (visit s ctx db x).2 = some v ∧
        ∃ vs, (walk s ctx db xs).2 = some vs ∧ v :: vs = out := by
  rw [walk]
  cases h : (visit s ctx db x).2 <;> simp [h]

/-- Success agrees with the hash-deduplicating batch lookup and requires
    every occurrence's authorizer to have returned normally. -/
theorem walk_iff (xs : List (Occurrence α ι)) (out : List (Snapshot ι)) :
    (walk s ctx db xs).2 = some out ↔
      (∀ x ∈ xs, x.returned = true) ∧ resolveBatch ctx db (xs.map (request s)) = some out := by
  have eq := batch_equivalent ctx db (xs.map (request s))
  unfold EquivalentBatch at eq
  rw [eq]
  clear eq
  induction xs generalizing out with
  | nil => simp [walk]
  | cons x xs ih =>
    simp [cons_iff, visit_iff, ih, List.mapM_cons, Option.bind_eq_some]
    constructor
    · rintro ⟨v, ⟨returned, head⟩, vs, ⟨others, tail⟩, rfl⟩
      exact ⟨⟨returned, others⟩, v, head, vs, tail, rfl⟩
    · rintro ⟨⟨returned, others⟩, v, head, vs, tail, rfl⟩
      exact ⟨v, ⟨returned, head⟩, vs, ⟨others, tail⟩, rfl⟩

def requests (out : List (Snapshot ι)) : List (AccessRequest α ι) :=
  out.map fun v => ⟨s.context, .vault .resolve, s.schema, some v.id, s.fields⟩

/-- A successful prefix contributes exactly one correctly addressed Resolve
    per returned reader in order. A later failure discards all those readers. -/
theorem after_prefix (xs rest : List (Occurrence α ι)) (out : List (Snapshot ι))
    (ok : (walk s ctx db xs).2 = some out) :
    walk s ctx db (xs ++ rest) =
      (requests s out ++ (walk s ctx db rest).1, (walk s ctx db rest).2.map (out ++ ·)) := by
  induction xs generalizing out with
  | nil =>
    simp [walk] at ok
    subst out
    simp [requests]
  | cons x xs ih =>
    obtain ⟨v, head, vs, tail, rfl⟩ := (cons_iff ..).mp ok
    obtain ⟨row, found, active, _, eq⟩ := (resolve_token_iff ..).mp ((visit_iff ..).mp head).2
    have called : (visit s ctx db x).1 = [vaultRequest s .resolve (some v.id)] := by
      have hit : fetch ctx db (ctx.digest x.token) = some row := (lookup_iff ..).mpr found
      simp [visit, hit, active, ← eq]
    rw [List.cons_append, walk]
    simp [head, called, ih vs tail, requests, vaultRequest, Function.comp_def]

/-- The caller, schema, ID and permissions agree at each input position.
    Zipping by position keeps two decisions on the same ID distinct. -/
theorem captured_decisions (same : ctx.schema = s.schema)
    (xs : List (Occurrence α ι)) (out : List (Snapshot ι)) (ok : (walk s ctx db xs).2 = some out) :
    (walk s ctx db xs).1 = requests s out ∧ xs.length = out.length ∧
    ∀ pair ∈ xs.zip out,
      let (x, v) := pair
      let d := x.authorizer ⟨s.context, .vault .resolve, s.schema, some v.id, s.fields⟩
      (∃ row, Identifies ctx db x.token row ∧ row.schema = s.schema ∧ row.id = v.id) ∧
        d.allowed = true ∧ v.permissions = d.fields := by
  constructor
  · simpa [walk] using congrArg Prod.fst (after_prefix s ctx db xs [] out ok)
  induction xs generalizing out with
  | nil =>
    simp [walk] at ok
    simp [ok]
  | cons x xs ih =>
    obtain ⟨v, head, vs, tail, rfl⟩ := (cons_iff ..).mp ok
    obtain ⟨length, rest⟩ := ih vs tail
    refine ⟨by simp [length], ?_⟩
    intro pair member
    rcases List.mem_cons.mp member with rfl | later
    · exact resolve_uses_row_decision s x.authorizer ctx db x.token same v ((visit_iff ..).mp head).2
    · exact rest _ later

theorem missing_or_revoked (xs rest : List (Occurrence α ι)) (out : List (Snapshot ι))
    (ok : (walk s ctx db xs).2 = some out) (x : Occurrence α ι)
    (absent : ¬∃ row, Identifies ctx db x.token row ∧ row.stored.status = .active) :
    walk s ctx db (xs ++ x :: rest) = (requests s out, none) := by
  rw [after_prefix s ctx db xs _ out ok, walk]
  simp only [← lookup_iff] at absent
  cases h : fetch ctx db (ctx.digest x.token) <;> simp_all [visit]

theorem denied_or_thrown (xs rest : List (Occurrence α ι)) (out : List (Snapshot ι))
    (ok : (walk s ctx db xs).2 = some out) (x : Occurrence α ι) (row : TokenEntry ι)
    (found : Identifies ctx db x.token row) (active : row.stored.status = .active)
    (stop : x.returned = false ∨
      (x.authorizer ⟨s.context, .vault .resolve, s.schema, some row.id, s.fields⟩).allowed = false) :
    walk s ctx db (xs ++ x :: rest) =
      (requests s out ++ [⟨s.context, .vault .resolve, s.schema, some row.id, s.fields⟩], none) := by
  rw [after_prefix s ctx db xs _ out ok, walk]
  rcases stop with threw | denied <;> simp_all [visit, (lookup_iff ..).mpr found, vaultRequest]

private def scope : Scope Nat := ⟨1, [97], ["city"]⟩
private def keys : Lookup := ⟨[97], "v1", fun _ => "hash"⟩
private def table : TokenTable Nat :=
  fun _ => some ⟨2, [97], "v1", ⟨Storage.storedRows [], none⟩, fun _ => .bytes [65]⟩
private def first : Occurrence Nat Nat :=
  ⟨⟨List.replicate 64 97, (Token.valid_token_iff _).mp (by decide)⟩,
    fun _ => ⟨true, fun _ => some .full⟩, true⟩

example :
    let second := { first with authorizer := fun _ => ⟨true, fun _ => none⟩ }
    (walk scope keys table [first, second]).2.map (List.map (fun v => v.permissions "city")) =
      some [some .full, none] := rfl
example :
    let result := walk scope keys table [first, { first with returned := false }, first]
    result.1.map AccessRequest.vaultId = [some 2, some 2] ∧ result.2 = none := ⟨rfl, rfl⟩

end Azukari.Vault.BatchAuthorization
