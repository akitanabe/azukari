import Azukari.Vault.ReadConsistency

namespace Azukari.Vault.TokenAnchor

open Azukari.Authorization Azukari.Authorization.RequestConsistency Azukari.Search

/-!
One management domain, with fresh internal IDs. Assume a successful handle
lookup identifies the right internal ID, and a failed lookup gives no target.
An anchor has no payload or parent. The store serializes the final check in
Vault::issueWithAnchor with revocation and commits or rolls back each write.
Reads use the anchor state from the same lookup as the record. The model
concerns new requests. Previously returned readers remain unchanged.
-/

inductive State where
  | missing
  | active
  | revoked (stamp : Nat)
  deriving DecidableEq

abbrev Anchors := String → State

inductive Action where
  | create
  | add (anchor : String) (schema : List UInt8)
  | revoke (anchor : String)

/-- TokenAnchorAuthorizer decisions for a trusted subject and operation. -/
abbrev Permissions := String → Action → Bool

inductive Change where
  | create
  | revoke (stamp : Nat)

structure Attempt where
  id : String
  change : Change
  subject : String
  permits : Permissions
  persisted : Bool

variable (db : Anchors) (a : Attempt)

/-- Only a fresh anchor can be created. Each revocation needs its own
    permission, and the first committed revocation fixes the timestamp. -/
def Committed (out : State) : Prop :=
  a.persisted = true ∧ match a.change with
  | .create => a.permits a.subject .create = true ∧ db a.id = .missing ∧ out = .active
  | .revoke stamp => a.permits a.subject (.revoke a.id) = true ∧
      ((db a.id = .active ∧ out = .revoked stamp) ∨
       ∃ first, db a.id = .revoked first ∧ out = .revoked first)

def write : Option State :=
  match a.change with
  | .create =>
    if a.permits a.subject .create && db a.id == .missing && a.persisted then
      some .active
    else none
  | .revoke stamp =>
    if a.permits a.subject (.revoke a.id) && a.persisted then
      match db a.id with
      | .missing => none
      | .active => some (.revoked stamp)
      | .revoked first => some (.revoked first)
    else none

theorem write_iff (out : State) : write db a = some out ↔ Committed db a out := by
  cases op : a.change <;> cases row : db a.id <;>
    simp [write, Committed, op, row, and_assoc, and_left_comm, and_comm] <;>
    intro _ _ <;> exact eq_comm

def applyWrite : Anchors :=
  match write db a with
  | none => db
  | some out => fun id => if id = a.id then out else db id

theorem rejected_unchanged (rejected : ¬ ∃ out, Committed db a out) :
    applyWrite db a = db := by
  unfold applyWrite
  cases h : write db a with
  | none => rfl
  | some out => exact (rejected ⟨out, (write_iff ..).mp h⟩).elim

theorem other_unchanged (id : String) (other : id ≠ a.id) :
    applyWrite db a id = db id := by
  unfold applyWrite
  cases write db a <;> simp [other]

theorem revoked_stays_revoked (id : String) (first : Nat) (prior : db id = .revoked first)
    (later : List Attempt) : later.foldl applyWrite db id = .revoked first := by
  induction later generalizing db with
  | nil => exact prior
  | cons op rest ih =>
    apply ih
    by_cases same : id = op.id
    · subst id
      cases action : op.change <;>
        simp [applyWrite, write, prior, action] <;> split <;> simp [prior]
    · exact (other_unchanged db op id same).trans prior

/-- As in Lifecycle, follow a single fresh record identity. The binding is
    its issuance history, even when the record itself has been erased. -/
structure RecordState where
  anchor : Option String
  status : Status
  deriving DecidableEq

variable (s : Scope String) (vault : Authorizer String String) (permits : Permissions)
  (id : String) (valid persisted : Bool)

/-- Both grants refer to the same subject and schema. The binding is
    mandatory on this path, even for a caller allowed to issue standalone. -/
def Published (row : RecordState) : Prop :=
  db id = .active ∧ permits s.context (.add id s.schema) = true ∧
  (vault ⟨s.context, .vault .issue, s.schema, none, s.fields⟩).allowed = true ∧
  valid = true ∧ persisted = true ∧ row = ⟨some id, .active⟩

def issueWithAnchor : Option RecordState := do
  if !permits s.context (.add id s.schema) || db id != .active then none
  let status ← issue (policy s vault) valid persisted
  return ⟨some id, status⟩

theorem issue_with_anchor_iff (row : RecordState) :
    issueWithAnchor db s vault permits id valid persisted = some row ↔
      Published db s vault permits id valid persisted row := by
  cases grant : permits s.context (.add id s.schema) <;> cases state : db id <;>
    simp [issueWithAnchor, Published, grant, state, Option.bind_eq_some,
      issue_eq_some_iff, Issued, OperationPermitted, policy, vaultRequest]
  constructor
  · rintro ⟨_, ⟨allow, ok, saved, rfl⟩, rfl⟩
    exact ⟨allow, ok, saved, rfl⟩
  · rintro ⟨allow, ok, saved, rfl⟩
    exact ⟨_, ⟨allow, ok, saved, rfl⟩, rfl⟩

variable (row : RecordState)

/-- Individual operations still use the token's status and policy. -/
def individual (recordId : String) (ops : List (Mutation × Policy String)) : RecordState :=
  { row with status := run recordId row.status ops }

theorem binding_immutable (recordId : String) (ops : List (Mutation × Policy String)) :
    (individual row recordId ops).anchor = row.anchor := rfl

theorem denied_individual_unchanged (recordId : String) (action : Mutation) (p : Policy String)
    (denied : ¬ OperationPermitted p (action.request recordId)) :
    individual row recordId [(action, p)] = row := by
  simp [individual, run, denied_preserves_status recordId row.status action p denied]

/-- Effective status drives resolve, resolveMany and candidate retrieval.
    A dangling reference fails closed even if the token itself is active. -/
def effective : Status :=
  match row.status, row.anchor with
  | .active, some anchor => if db anchor == .active then .active else .revoked
  | _, _ => row.status

theorem effective_active_iff :
    effective db row = .active ↔
      row.status = .active ∧ ∀ anchor, row.anchor = some anchor → db anchor = .active := by
  cases status : row.status <;> cases link : row.anchor <;> simp [effective, link, status]

/-- Even after an anchor was revoked, the caller can erase individual
    records with the usual grant. No later grant restores them. -/
theorem erased_individual_stays_missing (recordId : String) (p : Policy String)
    (granted : OperationPermitted p (.erase recordId)) (later : List (Mutation × Policy String)) :
    effective db (individual row recordId ((.erase, p) :: later)) = .missing := by
  rw [← authorized_iff] at granted
  have gone : step recordId row.status (.erase, p) = .missing := by
    cases status : row.status <;> simp [step, Mutation.request, erase, status, granted]
  have missing : (individual row recordId ((.erase, p) :: later)).status = .missing := by
    change run recordId (step recordId row.status (.erase, p)) later = .missing
    rw [gone, erased_stays_missing]
  simp [effective, missing]

theorem unaffected (unrelated : row.anchor ≠ some a.id) :
    effective (applyWrite db a) row = effective db row := by
  cases status : row.status <;> simp [effective, status]
  cases link : row.anchor with
  | none => rfl
  | some anchor =>
    have other : anchor ≠ a.id := by simpa [link] using unrelated
    simp [other_unchanged db a anchor other]

/-- Either serialization of issueWithAnchor and a committed revocation.
    If issue committed first, no later operation can restore access, even
    with a new grant. If revocation committed first, no issue can commit. -/
theorem issue_revoke_race (stamp : Nat) (committed : write db a = some (.revoked stamp))
    (later : List Attempt) :
    let final := later.foldl applyWrite (applyWrite db a)
    issueWithAnchor final s vault permits a.id valid persisted = none ∧
    (issueWithAnchor db s vault permits a.id valid persisted = some row →
      ∀ token ops, effective final (individual row token ops) ≠ .active) := by
  intro final
  have stopped : final a.id = .revoked stamp :=
    revoked_stays_revoked _ _ _ (by simp [applyWrite, committed]) later
  constructor
  · simp [issueWithAnchor, stopped]
  · intro success token ops
    obtain ⟨_, _, _, _, _, rfl⟩ := (issue_with_anchor_iff ..).mp success
    simp [effective_active_iff, binding_immutable, stopped]

/- The same internal ID determines the link for both read paths, across
    all registered schemas. Only reads apply this filter. The stored
    row is still available for individually authorized revoke and erase. -/
variable (links : String → Option String) (records : History.State)

def visible (r : IndexedQuery.Row) : Bool :=
  effective db ⟨links r.id, r.stored.status⟩ == .active

def readTable : TokenTable String :=
  fun hash => (records.db.table hash).filter (visible db links)

theorem resolve_iff (ctx : Lookup) (req : ReadRequest String) (out : Snapshot String) :
    resolveToken ctx (readTable db links records) req = some out ↔
      ∃ r, Identifies ctx records.db.table req.token r ∧ r.stored.status = .active ∧
        (∀ anchor, links r.id = some anchor → db anchor = .active) ∧
        OperationPermitted req.policy (.resolve r.id) ∧
        (⟨r.id, r.payload, req.grants r.id⟩ : Snapshot String) = out := by
  simp only [resolve_token_iff, Identifies, readTable, Option.filter_eq_some,
    visible, beq_iff_eq, effective_active_iff]
  apply exists_congr
  intro r
  exact ⟨fun ⟨⟨⟨hit, _, live⟩, shape⟩, active, grants⟩ =>
    ⟨⟨hit, shape⟩, active, live, grants⟩,
    fun ⟨⟨hit, shape⟩, active, live, grants⟩ =>
      ⟨⟨⟨hit, active, live⟩, shape⟩, active, grants⟩⟩

theorem inactive_anchor_blocks_reads (ctx : Lookup) (req : ReadRequest String)
    (r : IndexedQuery.Row) (found : records.db.table (ctx.digest req.token) = some r)
    (bound : links r.id = some id) (stopped : db id ≠ .active)
    (batch : List (ReadRequest String)) (member : req ∈ batch) (q : IndexedQuery) :
    resolveToken ctx (readTable db links records) req = none ∧
    resolveBatch ctx (readTable db links records) batch = none ∧
    r ∉ q.candidates (records.db.rows.filter (visible db links)) := by
  have failed : resolveToken ctx (readTable db links records) req = none := by
    cases result : resolveToken ctx (readTable db links records) req with
    | none => rfl
    | some out =>
      obtain ⟨r', ⟨hit, _⟩, _, live, _⟩ := (resolve_iff ..).mp result
      have eq : r' = r := Option.some.inj (hit.symm.trans found)
      exact (stopped (live id (eq.symm ▸ bound))).elim
  refine ⟨failed, failed_lookup_aborts_batch _ _ _ member failed, ?_⟩
  simp [IndexedQuery.candidates, visible, effective_active_iff, bound, stopped]

open AuthorizedSearch

/-- Candidate retrieval excludes inactive anchors before policy callbacks.
    On the visible subset the existing index and authorization proofs give
    the same order, exact matches, and field projections as ordinary search. -/
theorem search_result (q : Query) (tag : String → List UInt8 → String)
    (inv : History.Invariant (indexed s vault q tag) records) (start : SearchCalls)
    (calls : String → Calls) (out : List ProjectedRecord)
    (ok : runSearch (bindQuery s vault q) start
      (attempts s vault q tag (records.db.rows.filter (visible db links)) calls) = some out) :
    ∃ rows : List IndexedQuery.Row,
      (∀ r, r ∈ rows ↔ (∃ h, records.db.table h = some r) ∧
        (∀ anchor, links r.id = some anchor → db anchor = .active) ∧
        AuthorizedMatch s vault q r) ∧
      (rows.map TokenEntry.id).Pairwise (· ≤ ·) ∧ (rows.map TokenEntry.id).Nodup ∧
      out = rows.map (ReadConsistency.projectionFor s vault q) := by
  have unique := ((List.filter_sublist (p := visible db links) (l := records.db.rows)).map
    TokenEntry.id).nodup inv.ids
  obtain ⟨_, _, rows, members, ordered, distinct, result⟩ :=
    successful_search s vault q tag _ unique
      (fun r h => inv.indexed r (List.mem_filter.mp h).1) start calls out ok
  refine ⟨rows, ?_, ordered, distinct, result⟩
  intro r
  rw [members, List.mem_filter, ReadConsistency.stored records inv]
  simp only [visible, beq_iff_eq, effective_active_iff]
  exact ⟨fun ⟨⟨hit, _, live⟩, matched⟩ => ⟨hit, live, matched⟩,
    fun ⟨hit, live, matched⟩ => ⟨⟨hit, matched.2.1, live⟩, matched⟩⟩

private def scope : Scope String := ⟨"owner", [97], ["city"]⟩
private def grants : Permissions
  | "owner", .add "a" [97] | "owner", .create | "owner", .revoke "a" => true
  | _, _ => false

private def created := applyWrite (fun _ => .missing) ⟨"a", .create, "owner", grants, true⟩
private def stopped := applyWrite created ⟨"a", .revoke 1, "owner", grants, true⟩
private def publish (anchors : Anchors) (allowed : Bool) :=
  issueWithAnchor anchors scope (fun _ => ⟨allowed, fun _ => none⟩) grants "a" true true

example : publish created true = some ⟨some "a", .active⟩ := rfl
example : publish created false = none := rfl
example : publish stopped true = none := rfl
example : write stopped ⟨"a", .revoke 2, "owner", grants, true⟩ = some (.revoked 1) := rfl
example : write stopped ⟨"a", .revoke 2, "other", grants, true⟩ = none := rfl
example : effective stopped ⟨none, .active⟩ = .active := rfl
example : effective stopped ⟨some "missing", .active⟩ = .revoked := rfl

end Azukari.Vault.TokenAnchor
