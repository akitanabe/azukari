import Azukari.Search.SearchFailure
import Azukari.Vault.TokenLookup

namespace Azukari.Authorization.RequestConsistency

open Azukari.Vault Azukari.Search Azukari.Record

/-- The application supplies a trusted context. Schema fields are in declaration order. -/
structure Scope (α : Type) where
  context : α
  schema : List UInt8
  fields : List String

inductive Action where
  | vault (op : Operation)
  | search
  deriving DecidableEq

structure AccessRequest (α ι : Type) where
  context : α
  operation : Action
  schema : List UInt8
  vaultId : Option ι
  fields : List String

structure Decision where
  allowed : Bool
  fields : String → Option Disclosure

/-- Outcomes at a particular occurrence. Repeated calls may use different outcomes.
    The event trace in DecryptionOrder determines which calls actually occur. -/
abbrev Authorizer (α ι : Type) := AccessRequest α ι → Decision

variable {α ι : Type} (s : Scope α) (p : Authorizer α ι)

/-- Vault requests always address the entire schema, including fields omitted by the caller. -/
def Addresses (r : Request ι) (a : AccessRequest α ι) : Prop :=
  match r with
  | .issue => a = ⟨s.context, .vault .issue, s.schema, none, s.fields⟩
  | .resolve id => a = ⟨s.context, .vault .resolve, s.schema, some id, s.fields⟩
  | .revoke id => a = ⟨s.context, .vault .revoke, s.schema, some id, s.fields⟩
  | .erase id => a = ⟨s.context, .vault .erase, s.schema, some id, s.fields⟩

def vaultRequest (op : Operation) (id : Option ι) : AccessRequest α ι :=
  ⟨s.context, .vault op, s.schema, id, s.fields⟩

def policy : Policy ι := fun op id => (p (vaultRequest s op id)).allowed

theorem vault_authorized_iff (r : Request ι) :
    authorized (policy s p) r = true ↔
      ∃ a, Addresses s r a ∧ (p a).allowed = true := by
  cases r <;> simp [Addresses, authorized, policy, vaultRequest, Request.operation, Request.vaultId]

/-- One ReadRequest per resolve or resolveMany occurrence. -/
def readRequest (token : Token) : ReadRequest ι :=
  ⟨token, policy s p, fun id => (p (vaultRequest s .resolve (some id))).fields⟩

theorem resolve_uses_row_decision (ctx : Lookup) (db : TokenTable ι) (token : Token)
    (same : ctx.schema = s.schema) (out : Snapshot ι)
    (ok : resolveToken ctx db (readRequest s p token) = some out) :
    let d := p ⟨s.context, .vault .resolve, s.schema, some out.id, s.fields⟩
    (∃ row, Identifies ctx db token row ∧ row.schema = s.schema ∧ row.id = out.id) ∧
      d.allowed = true ∧ out.permissions = d.fields := by
  obtain ⟨row, found, _, grant, rfl⟩ := (resolve_token_iff ..).mp ok
  exact ⟨⟨row, found, found.2.1.trans same, rfl⟩, grant, rfl⟩

/-- Both Search calls name just the requested field. Resolve is a separate
    decision on the entire candidate, including the field being matched. -/
def FullSearch (field : String) (id : Option ι) : Prop :=
  let d := p ⟨s.context, .search, s.schema, id, [field]⟩
  d.allowed = true ∧ d.fields field = some .full

def searchDecision (field : String) (id : Option ι) : Decision :=
  p ⟨s.context, .search, s.schema, id, [field]⟩

def bindQuery (q : Query) : Query :=
  let d := searchDecision s p q.field none
  { q with fields := s.fields, searchAllowed := d.allowed, permission := d.fields q.field }

/-- The store supplies a candidate for this schema. Obtain the ID and payload
    from the same row. The token key version plays no part in discovery. -/
def bindCandidate (q : Query) (row : TokenEntry ι) : Candidate :=
  let find := searchDecision s p q.field (some row.id)
  let read := p (vaultRequest s .resolve (some row.id))
  ⟨row.stored.status != .active, find.allowed, find.fields q.field,
    read.allowed, read.fields, row.payload⟩

/-- Even a failed decrypt requires all three grants for this context and row.
    Captured disclosure permissions come from the very same Resolve decision. -/
theorem search_uses_same_request (q : Query) (row : TokenEntry ι)
    (start : SearchCalls) (calls : Calls)
    (started : prepareSearch (bindQuery s p q) start = true)
    (reached : Event.decrypt ∈ (inspect (bindQuery s p q) (bindCandidate s p q row) calls).1) :
    let d := p ⟨s.context, .vault .resolve, s.schema, some row.id, s.fields⟩
    FullSearch s p q.field none ∧ FullSearch s p q.field (some row.id) ∧
      d.allowed = true ∧ (bindCandidate s p q row).permissions = d.fields := by
  obtain ⟨⟨_, schema⟩, _, find, resolve⟩ := decryption_authorized _ _ _ _ started reached
  exact ⟨schema, find, resolve, rfl⟩

/-- Given a successful schema check, row selection is equivalent to the grants
    on this ID and the exact value on the same row. -/
theorem selected_for_request_iff (q : Query) (row : TokenEntry ι) :
    selectCandidate (bindQuery s p q) (bindCandidate s p q row) = true ↔
      row.stored.status = .active ∧ FullSearch s p q.field (some row.id) ∧
      (p ⟨s.context, .vault .resolve, s.schema, some row.id, s.fields⟩).allowed = true ∧
      row.payload q.field = .bytes q.value := by
  simp [selected_iff, Qualifies, Eligible, bindQuery, bindCandidate, searchDecision,
    vaultRequest, FullSearch, SearchPermitted, ExactMatch, and_assoc]

private def reader : Scope Nat := ⟨1, [97], ["city", "building"]⟩
private def grants : Authorizer Nat Nat := fun a =>
  ⟨a.context == 1 && (a.vaultId == none || a.vaultId == some 2),
    fun _ => if a.operation == .search then some .full else none⟩
private def query : Query := ⟨[], ["city"], fun _ => none, "city", [], false, none⟩
private def row (id : Nat) : TokenEntry Nat :=
  ⟨id, [97], "v1", ⟨Storage.storedRows [], none⟩, fun _ => .bytes []⟩

#guard prepareSearch (bindQuery reader grants query) {}
example : (inspect (bindQuery reader grants query) (bindCandidate reader grants query (row 2)) {}).2 =
    some true := rfl
example : (bindCandidate reader grants query (row 2)).permissions "city" = none := rfl
example : (inspect (bindQuery reader grants query) (bindCandidate reader grants query (row 3)) {}).2 =
    some false := rfl
example : prepareSearch (bindQuery { reader with context := 2 } grants query) {} = false := rfl

end Azukari.Authorization.RequestConsistency
