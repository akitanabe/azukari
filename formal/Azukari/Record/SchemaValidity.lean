namespace Azukari.Record

/-- The schema name is a byte string. -/
def ValidSchemaName (name : List UInt8) : Prop :=
  ∃ first rest, name = first :: rest ∧
    ('a'.toNat ≤ first.toNat ∧ first.toNat ≤ 'z'.toNat) ∧
    ∀ b ∈ rest, ('a'.toNat ≤ b.toNat ∧ b.toNat ≤ 'z'.toNat) ∨
      ('0'.toNat ≤ b.toNat ∧ b.toNat ≤ '9'.toNat) ∨ b.toNat = '_'.toNat

/-- Only UTF-8 string keys enter this model. PHP encodes an empty array as
    a JSON list and cannot decode object properties starting with NUL. -/
def ObjectFields (fields : List String) : Prop :=
  fields ≠ [] ∧ ∀ f ∈ fields, f.toList.head? ≠ some '\x00'

/-- Index lists project one search mode at a time. Search.AffixIndex
    checks uniqueness across field/mode pairs and validates the lengths. -/
def ValidSchema (name : List UInt8) (fields indexes : List String) : Prop :=
  (ValidSchemaName name ∧ ObjectFields fields) ∧ indexes.Nodup ∧ indexes ⊆ fields

def validSchemaName : List UInt8 → Bool
  | [] => false
  | first :: rest =>
    let lower := fun (b : UInt8) => 97 ≤ b.toNat && b.toNat < 123
    lower first && rest.all fun b =>
      lower b || ((48 ≤ b.toNat && b.toNat < 58) || b.toNat == 95)

/-- Schema::__construct checks every field, including unindexed fields. -/
def validSchema (name : List UInt8) (fields indexes : List String) : Bool :=
  (validSchemaName name && (!fields.isEmpty && fields.all (fun f => f.toList.head? != some '\x00'))) &&
    (fields.filter indexes.contains).length == indexes.length

private theorem subset_size {xs ys : List String} (unique : xs.Nodup) (sub : xs ⊆ ys) :
    xs.length ≤ ys.length ∧ (xs.length = ys.length → xs.Perm ys) := by
  induction xs generalizing ys with
  | nil =>
    simp
    exact fun h => List.length_eq_zero_iff.mp h.symm
  | cons a xs ih =>
    obtain ⟨fresh, nd⟩ := List.nodup_cons.mp unique
    obtain ⟨mem, incl⟩ := List.cons_subset.mp sub
    have subset : xs ⊆ ys.erase a := by
      intro b hb
      exact (List.mem_erase_of_ne (show b ≠ a from fun e => fresh (e ▸ hb))).mpr (incl hb)
    obtain ⟨bound, perm⟩ := ih nd subset
    have len := List.length_erase_of_mem mem
    have pos := List.length_pos_of_mem mem
    rw [List.length_cons]
    exact ⟨by omega, fun h => List.cons_perm_iff_perm_erase.mpr ⟨mem, perm (by omega)⟩⟩

theorem known_keys_iff (fields keys : List String) (unique : fields.Nodup) :
    (fields.filter keys.contains).length = keys.length ↔ keys.Nodup ∧ keys ⊆ fields := by
  have nd := unique.sublist (List.filter_sublist (p := keys.contains))
  have sub : fields.filter keys.contains ⊆ keys :=
    fun _ h => List.contains_iff_mem.mp (List.mem_filter.mp h).2
  obtain ⟨bound, perm⟩ := subset_size nd sub
  constructor
  · intro h
    exact ⟨(perm h).nodup_iff.mp nd, fun _ hx => (List.mem_filter.mp ((perm h).symm.subset hx)).1⟩
  · rintro ⟨distinct, incl⟩
    have reverse : keys ⊆ fields.filter keys.contains :=
      fun _ h => List.mem_filter.mpr ⟨incl h, List.contains_iff_mem.mpr h⟩
    exact Nat.le_antisymm bound (subset_size distinct reverse).1

theorem valid_schema_iff (name : List UInt8) (fields indexes : List String)
    (unique : fields.Nodup) :
    validSchema name fields indexes = true ↔ ValidSchema name fields indexes := by
  rw [validSchema, ValidSchema, Bool.and_eq_true, beq_iff_eq, known_keys_iff _ _ unique]
  rw [Bool.and_eq_true]
  apply and_congr_left'
  apply and_congr
  case h₂ => simp [ObjectFields, List.all_eq_true, bne_iff_ne]
  cases name <;> simp [validSchemaName, ValidSchemaName, List.all_eq_true, Nat.lt_succ_iff]
  constructor
  · exact fun h => ⟨_, _, ⟨rfl, rfl⟩, h⟩
  · rintro ⟨_, _, ⟨rfl, rfl⟩, h⟩
    exact h

example : validSchema [97, 95, 49] ["city"] ["city"] = true := by decide
example : validSchema [97] ["city"] ["city", "city"] = false := by decide
example : validSchema [97] [] [] = false := by decide
example : validSchema [97] ["city", "\x00unit"] ["city"] = false := by decide
example : validSchema [97] ["", "a\x00b", "01", "市"] [""] = true := by decide

end Azukari.Record
