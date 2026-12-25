namespace Azukari.Vault

/-- Status of one token in the active database. Erasure makes the lookup missing. -/
inductive Status where
  | missing
  | active
  | revoked
  deriving DecidableEq

end Azukari.Vault
