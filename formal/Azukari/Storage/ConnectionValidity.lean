namespace Azukari.Storage

inductive Backend where
  | sqlite | mysql

/-- Observable PDO attributes. The store uses lower-case column names.
    Assume the driver honors these attributes, the documented migrations
    are installed, and MySQL runs in strict SQL mode. -/
structure Connection where
  driver : String
  exceptions : Bool := true
  stringify : Bool := false
  uppercase : Bool := false
  naturalNulls : Bool := true
  autocommit : Bool := true
  fetchTableNames : Bool := false

/-- Both drivers must preserve integer format versions, lowercase column
    names and a genuine null revoked_at on active rows. MySQL must also
    leave column names unqualified, as checked by Compatible. -/
def PreservesRowTypes (c : Connection) : Prop :=
  c.stringify = false ∧ c.uppercase = false ∧ c.naturalNulls = true

def Compatible (backend : Backend) (c : Connection) (schemaBytes : Nat) : Prop :=
  PreservesRowTypes c ∧ c.exceptions = true ∧
  match backend with
  | .sqlite => c.driver = "sqlite"
  | .mysql => c.driver = "mysql" ∧ c.autocommit = true ∧ c.fetchTableNames = false ∧ schemaBytes ≤ 58

/-- Check immutable driver and schema at construction. Check mutable
    attributes again at the Vault and VaultSearch entry guard. -/
def settingsOK (backend : Backend) (c : Connection) : Bool :=
  c.exceptions && !c.stringify && !c.uppercase && c.naturalNulls &&
    match backend with
    | .sqlite => true
    | .mysql => c.autocommit && !c.fetchTableNames

def acceptsConnection (backend : Backend) (c : Connection) (schemaBytes : Nat) : Bool :=
  settingsOK backend c &&
    match backend with
    | .sqlite => c.driver == "sqlite"
    | .mysql => c.driver == "mysql" && schemaBytes ≤ 58

theorem connection_valid_iff (backend : Backend) (c : Connection) (schemaBytes : Nat) :
    acceptsConnection backend c schemaBytes = true ↔ Compatible backend c schemaBytes := by
  cases backend <;>
    simp [acceptsConnection, settingsOK, Compatible, PreservesRowTypes, and_assoc, and_comm,
      and_left_comm]

theorem entry_preserves_row_types (backend : Backend) (c : Connection)
    (accepted : settingsOK backend c = true) : PreservesRowTypes c := by
  simp [settingsOK] at accepted
  exact ⟨accepted.1.1.1.2, accepted.1.1.2, accepted.1.2⟩

theorem stringify_rejected (backend : Backend) (c : Connection) :
    settingsOK backend { c with stringify := true } = false := by
  simp [settingsOK]

theorem mysql_table_names_rejected (c : Connection) (schemaBytes : Nat) :
    let qualified := { c with fetchTableNames := true }
    acceptsConnection .mysql qualified schemaBytes = false ∧ settingsOK .mysql qualified = false := by
  simp [acceptsConnection, settingsOK]

example : acceptsConnection .sqlite { driver := "sqlite" } 59 = true := rfl
example : acceptsConnection .mysql { driver := "mysql" } 58 = true := rfl
example : acceptsConnection .mysql { driver := "mysql" } 59 = false := rfl
example : acceptsConnection .mysql { driver := "mysql", autocommit := false } 1 = false := rfl
example : acceptsConnection .mysql { driver := "mysql", fetchTableNames := true } 1 = false := rfl

end Azukari.Storage
