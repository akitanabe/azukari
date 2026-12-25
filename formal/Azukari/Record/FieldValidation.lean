namespace Azukari.Record

/-- A present PHP value. Non-string, non-null values share one rejection case. -/
inductive FieldInput where
  | bytes (value : List UInt8)
  | nullValue
  | other
  deriving DecidableEq

def ValidField (nullable : Bool) (value : FieldInput) : Prop :=
  (∃ bytes, value = .bytes bytes) ∨ (nullable = true ∧ value = .nullValue)

def validField (nullable : Bool) : FieldInput → Bool
  | .nullValue => nullable
  | .bytes _ => true
  | .other => false

theorem valid_field_iff (nullable : Bool) (value : FieldInput) :
    validField nullable value = true ↔ ValidField nullable value := by
  cases value <;> simp [validField, ValidField]

theorem null_requires_nullable (nullable : Bool) :
    validField nullable .nullValue = true ↔ nullable = true := by rfl

example : validField false (.bytes []) = true := rfl
example : validField true .other = false := rfl

end Azukari.Record
