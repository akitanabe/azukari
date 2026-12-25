namespace Azukari.Token

/-- Token::__construct checks the entire PHP byte string, including any trailing newline.
    The format check alone establishes neither issuance nor ownership. -/
def ValidToken (bytes : List UInt8) : Prop :=
  bytes.length = 64 ∧ ∀ b ∈ bytes,
    ('0'.toNat ≤ b.toNat ∧ b.toNat ≤ '9'.toNat) ∨
    ('a'.toNat ≤ b.toNat ∧ b.toNat ≤ 'f'.toNat)

def validToken (bytes : List UInt8) : Bool :=
  bytes.length == 64 && bytes.all fun b =>
    (48 ≤ b.toNat && b.toNat < 58) || (97 ≤ b.toNat && b.toNat < 103)

theorem valid_token_iff (bytes : List UInt8) :
    validToken bytes = true ↔ ValidToken bytes := by
  simp [validToken, ValidToken, Nat.lt_succ_iff]

theorem wrong_length_rejected (bytes : List UInt8) (h : bytes.length ≠ 64) :
    validToken bytes = false := by
  simp [validToken, h]

example : validToken (List.replicate 64 97) = true := by decide
example : validToken (65 :: List.replicate 63 97) = false := by decide

end Azukari.Token
