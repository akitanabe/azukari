import Azukari.Token.TokenValidity
import Azukari.Search.SearchLifecycle
import Azukari.Vault.ResolveMany

namespace Azukari.Vault

open Azukari.Authorization Azukari.Record Azukari.Search Azukari.Token

abbrev Token := { bytes : List UInt8 // ValidToken bytes }

/-- The provider fixes the active version and its key for a lookup. Hashes
    are opaque. The unique token_hash constraint gives at most one joined ID. -/
structure Lookup where
  schema : List UInt8
  version : String
  digest : Token → String

structure TokenEntry (ι : Type) where
  id : ι
  schema : List UInt8
  version : String
  stored : StoredToken
  payload : String → StoredField

abbrev TokenTable (ι : Type) := String → Option (TokenEntry ι)

/-- One Resolve decision per occurrence, evaluated for the retrieved ID. -/
structure ReadRequest (ι : Type) where
  token : Token
  policy : Policy ι
  grants : ι → String → Option Disclosure

/-- Payload denotes the contents of the encrypted row. Constructing a reader
    does not decrypt it. Field access can still fail. -/
structure Snapshot (ι : Type) where
  id : ι
  payload : String → StoredField
  permissions : String → Option Disclosure

variable {ι : Type}

def Identifies (ctx : Lookup) (db : TokenTable ι) (token : Token) (row : TokenEntry ι) : Prop :=
  db (ctx.digest token) = some row ∧ row.schema = ctx.schema ∧ row.version = ctx.version ∧
  row.stored.status ≠ .missing

/-- The schema-scoped join in PdoRecordLookup includes revoked rows so that
    callers can still erase them. Resolution checks revocation separately. -/
def fetch (ctx : Lookup) (db : TokenTable ι) (hash : String) : Option (TokenEntry ι) :=
  (db hash).filter fun row =>
    row.version == ctx.version && row.schema == ctx.schema &&
    row.stored.rows.token && row.stored.rows.payload

def observe (req : ReadRequest ι) (row : TokenEntry ι) : Observation (Snapshot ι) :=
  ⟨row.stored.status, authorized req.policy (.resolve row.id),
    ⟨row.id, row.payload, req.grants row.id⟩⟩

def resolveToken (ctx : Lookup) (db : TokenTable ι) (req : ReadRequest ι) : Option (Snapshot ι) :=
  (fetch ctx db (ctx.digest req.token)).bind fun row =>
    let o := observe req row
    resolve o.status o.allowed o.snapshot

theorem lookup_iff (ctx : Lookup) (db : TokenTable ι) (token : Token) (row : TokenEntry ι) :
    fetch ctx db (ctx.digest token) = some row ↔ Identifies ctx db token row := by
  unfold fetch Identifies
  cases db (ctx.digest token) with
  | none => simp
  | some r =>
    simp only [Option.filter]
    split <;> rename_i h
    · simp at h
      obtain ⟨⟨⟨version, schema⟩, tokenPresent⟩, payloadPresent⟩ := h
      simp only [Option.some.injEq]
      constructor
      · rintro rfl
        simp [StoredToken.status, version, schema, tokenPresent, payloadPresent]
        split <;> decide
      · exact And.left
    · simp only [reduceCtorEq, false_iff, Option.some.injEq]
      rintro ⟨rfl, schema, version, found⟩
      apply h
      cases tok : r.stored.rows.token <;> cases payload : r.stored.rows.payload <;>
        simp_all [StoredToken.status]

theorem resolve_token_iff (ctx : Lookup) (db : TokenTable ι) (req : ReadRequest ι)
    (out : Snapshot ι) :
    resolveToken ctx db req = some out ↔
      ∃ row, Identifies ctx db req.token row ∧ row.stored.status = .active ∧
        OperationPermitted req.policy (.resolve row.id) ∧
        (⟨row.id, row.payload, req.grants row.id⟩ : Snapshot ι) = out := by
  simp only [resolveToken, Option.bind_eq_some, lookup_iff, observe, resolve_for_iff]

theorem wrong_scope_rejected (ctx : Lookup) (db : TokenTable ι) (req : ReadRequest ι)
    (row : TokenEntry ι) (atHash : db (ctx.digest req.token) = some row)
    (wrong : row.schema ≠ ctx.schema ∨ row.version ≠ ctx.version) :
    resolveToken ctx db req = none := by
  cases h : resolveToken ctx db req with
  | none => rfl
  | some out =>
    obtain ⟨r, ⟨found, schema, version, _⟩, _⟩ := (resolve_token_iff ..).mp h
    rw [atHash] at found
    cases found
    exact (wrong.elim (· schema) (· version)).elim

/-- The joined lookup for this hash after the mutation commits. -/
def afterMutation (db : TokenTable ι) (hash : String) (row : TokenEntry ι)
    (updated : StoredToken) : TokenTable ι :=
  fun k => if k = hash then
    if updated.status = .missing then none else some { row with stored := updated }
  else db k

/-- Once this record is revoked or erased, even a different policy cannot
    authorize a fresh read through its token. -/
theorem fresh_read_after_mutation (ctx : Lookup) (db : TokenTable ι) (next : ReadRequest ι)
    (row : TokenEntry ι) (action : Mutation) (p : Policy ι) (stamp writes : Nat)
    (committed : (mutate row.id row.stored action p stamp writes).2 = true) :
    let updated := (mutate row.id row.stored action p stamp writes).1
    resolveToken ctx (afterMutation db (ctx.digest next.token) row updated) next = none := by
  intro updated
  have blocked : resolve updated.status true () = none :=
    committed_mutation_blocks_resolve row.id row.stored action p stamp writes committed [] true ()
  cases h : resolveToken ctx (afterMutation db (ctx.digest next.token) row updated) next with
  | none => rfl
  | some snapshot =>
    obtain ⟨fresh, ⟨lookup, _, _, _⟩, active, _, _⟩ := (resolve_token_iff ..).mp h
    simp only [afterMutation, if_true] at lookup
    split at lookup
    · contradiction
    · cases lookup
      change updated.status = .active at active
      rw [active] at blocked
      contradiction

/-- Extend the fresh-ID issuance model with the unique token_hash constraint.
    A conflicting insert cannot replace an existing record. -/
def registerIssue (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι)
    (id : ι) (token : Token) : TokenTable ι :=
  fun hash => if w.persisted.2 && hash == ctx.digest token && (db hash).isNone then
    some ⟨id, w.schema, ctx.version, w.initialToken, w.payload⟩
  else db hash

theorem existing_hash_preserved (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι)
    (id : ι) (token : Token) (taken : db (ctx.digest token) ≠ none) :
    registerIssue ctx db w id token = db := by
  funext hash
  by_cases h : hash = ctx.digest token
  · simp [registerIssue, h, taken]
  · simp [registerIssue, beq_eq_false_iff_ne.mpr h]

theorem issued_token_resolves (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι)
    (id : ι) (req : ReadRequest ι) (ok : w.persisted.2 = true) (same : w.schema = ctx.schema)
    (fresh : db (ctx.digest req.token) = none) (grant : OperationPermitted req.policy (.resolve id)) :
    resolveToken ctx (registerIssue ctx db w id req.token) req =
      some ⟨id, w.payload, req.grants id⟩ := by
  apply (resolve_token_iff ..).mpr
  have active : w.initialToken.status = .active := by
    simp [w.initial_token_status, w.initial_status_eq, ok]
  exact ⟨⟨id, w.schema, ctx.version, w.initialToken, w.payload⟩,
    ⟨by simp [registerIssue, ok, fresh], same, rfl, by simp [active]⟩, active, grant, rfl⟩

theorem other_hash_unchanged (ctx : Lookup) (db : TokenTable ι) (w : IndexWrite ι)
    (id : ι) (token : Token) (hash : String) (other : hash ≠ ctx.digest token) :
    registerIssue ctx db w id token hash = db hash := by
  simp [registerIssue, beq_eq_false_iff_ne.mpr other]

private def request : ReadRequest Nat :=
  ⟨⟨List.replicate 64 97, (valid_token_iff _).mp (by decide)⟩, fun _ _ => true, fun _ _ => some .full⟩
private def keys : Lookup := ⟨[97], "v1", fun _ => "h"⟩
private def table : TokenTable Nat :=
  fun h => if h == "h" then
    some ⟨1, [97], "v1", ⟨Storage.storedRows [], none⟩, fun _ => .bytes [65]⟩ else none

example : (resolveToken keys table request).map Snapshot.id = some 1 := rfl
example : resolveToken { keys with version := "v2" } table request = none := rfl
example : resolveToken { keys with schema := [98] } table request = none := rfl

end Azukari.Vault
