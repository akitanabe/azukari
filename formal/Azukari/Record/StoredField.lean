namespace Azukari.Record

/-- One field of a decoded payload. PHP string equality compares bytes. -/
inductive StoredField where
  | missing
  | nullValue
  | bytes (value : List UInt8)
  deriving DecidableEq

def StoredField.value : StoredField → Option (List UInt8)
  | .bytes v => some v
  | _ => none

end Azukari.Record
