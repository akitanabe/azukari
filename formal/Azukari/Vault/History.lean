import Azukari.Authorization.RequestConsistency
import Azukari.Vault.IssueConsistency
import Azukari.Storage.GuardedOperations

namespace Azukari.Vault.History

open Azukari.Authorization Azukari.Record Azukari.Storage Azukari.Search
open IssueConsistency GuardedOperations

/-!
Finite serialized writes on a compatible store. Reads observe any prefix.
As in IssueConsistency assume fresh internal IDs, definite commit or rollback,
and stable index configuration for the schema being searched. Token hashes
can collide. Usage always comes from the preceding state, even after failure.
No assumption about the relationship between search and disclosure grants.
-/

structure State where
  db : Records
  usage : Usage

def empty : State := ⟨⟨[], fun _ => ⟨"", 0⟩⟩, fun _ => 0⟩

structure Invariant (q : IndexedQuery) (s : State) : Prop where
  hashes : (s.db.entries.map Prod.fst).Nodup
  ids : (s.db.rows.map TokenEntry.id).Nodup
  indexed : ∀ r ∈ s.db.rows, q.Indexed r
  bounded : ∀ k, s.usage k ≤ attemptLimit
  charged : ∀ r ∈ s.db.rows, 0 < s.usage (s.db.versions r.id).dataKey

variable (q : IndexedQuery) (s : State)

def issue (a : Attempt) : State :=
  let result := transition s.db { a with write.usage := s.usage }
  ⟨result.records, result.usage⟩

open RequestConsistency

/-- All calls on this configuration address the issuing schema. The
    request context and decisions may differ for each operation. -/
def scopeFor {α : Type} (a : Attempt) (caller : α) : Scope α :=
  ⟨caller, a.write.schema, a.write.req.fields⟩

def asIssuer {α : Type} (a : Attempt) (caller : α) (p : Authorizer α String) : Attempt :=
  { a with write.req.policy := policy (scopeFor a caller) p }

/-- With the same token provider, a committed issue round-trips through
    the store accepted at construction. Resolve has its own caller and grant.
    The data key and format are captured, not checked until first read. -/
theorem issued_lookup {α : Type} (a : Attempt) (ctx : Lookup) (storeSchema : List UInt8)
    (configured : lookupForStore a storeSchema = some ctx)
    (issued : (transition s.db { a with write.usage := s.usage }).issued.isSome = true)
    (caller : α) (p : Authorizer α String)
    (grant : (p ⟨caller, .vault .resolve, a.write.schema, some a.id, a.write.req.fields⟩).allowed = true) :
    let scope := scopeFor a caller
    let decision := p (vaultRequest scope .resolve (some a.id))
    (issue s a).db.resolve ctx (readRequest scope p a.token) =
      some ⟨⟨a.id, a.write.payload, decision.fields⟩, ⟨a.write.dataKey, a.format⟩⟩ := by
  rw [((lookup_for_store_iff ..).mp configured).2]
  exact committed_resolve s.db { a with write.usage := s.usage } issued
    (readRequest (scopeFor a caller) p a.token) rfl grant

private abbrev Entry := String × IndexedQuery.Row

/-- Apply a committed mutation to the joined rows, dropping erased entries. -/
private def edit (hash : String) (u : StoredToken) (e : Entry) : Option Entry :=
  if e.1 = hash then
    if u.status = .missing then none else some (e.1, { e.2 with stored := u })
  else some e

private theorem retained (hash : String) (u : StoredToken) (es : List Entry)
    (f : Entry → String) (stable : ∀ e : Entry, f (e.1, { e.2 with stored := u }) = f e) :
    ((es.filterMap (edit hash u)).map f).Sublist (es.map f) := by
  induction es with
  | nil => exact .slnil
  | cons e es ih =>
    by_cases same : e.1 = hash
    · by_cases gone : u.status = .missing
      · simp only [List.filterMap_cons, edit, same, if_true, gone, List.map_cons]
        exact ih.cons _
      · simp only [List.filterMap_cons, edit, if_pos same, if_neg gone, List.map_cons, stable]
        exact ih.cons₂ _
    · simp only [List.filterMap_cons, edit, if_neg same, List.map_cons]
      exact ih.cons₂ _

structure Change where
  ctx : Lookup
  token : Token
  action : Mutation
  policy : Policy String
  stamp : Nat
  writes : Nat

variable (c : Change)

def change : State :=
  let hash := c.ctx.digest c.token
  match fetch c.ctx s.db.table hash with
  | none => s
  | some r =>
    let m := mutate r.id r.stored c.action c.policy c.stamp c.writes
    if m.2 then { s with db.entries := s.db.entries.filterMap (edit hash m.1) } else s

private theorem change_preserves (inv : Invariant q s) : Invariant q (change s c) := by
  unfold change
  dsimp only
  split
  · exact inv
  next r found =>
    split
    next ok =>
      let u := (mutate r.id r.stored c.action c.policy c.stamp c.writes).1
      let hash := c.ctx.digest c.token
      have inactive : u.status ≠ .active := committed_inactive _ _ _ _ _ _ ok
      have ids := retained hash u s.db.entries (TokenEntry.id ∘ Prod.snd) (fun _ => rfl)
      rw [← List.map_map, ← List.map_map] at ids
      refine ⟨inv.hashes.sublist (retained hash u _ Prod.fst (fun _ => rfl)),
        inv.ids.sublist ids, ?_, inv.bounded, ?_⟩
      · intro row mem
        obtain ⟨e, member, rfl⟩ := List.mem_map.mp mem
        obtain ⟨old, prior, h⟩ := List.mem_filterMap.mp member
        unfold edit at h
        split at h
        · split at h
          · contradiction
          cases h
          exact fun _ active => False.elim (inactive active)
        cases h
        exact inv.indexed _ (List.mem_map_of_mem prior)
      · intro row mem
        have prev := ids.subset (List.mem_map.mpr ⟨row, mem, rfl⟩)
        obtain ⟨old, member, eq⟩ := List.mem_map.mp prev
        rw [← eq]
        exact inv.charged old member
    · exact inv

/-- The search rows and the guarded token lookup describe the same mutation. -/
private theorem edited_lookup (es : List Entry) (hash k : String) (u : StoredToken) :
    (es.filterMap (edit hash u)).lookup k =
      if k = hash then
        if u.status = .missing then none else (es.lookup k).map fun r => { r with stored := u }
      else es.lookup k := by
  induction es with
  | nil => simp
  | cons e es ih =>
    obtain ⟨h, r⟩ := e
    by_cases same : h = hash
    · subst h
      by_cases hit : k = hash
      · subst k
        by_cases gone : u.status = .missing <;>
          simp [List.filterMap_cons, edit, gone, ih, -List.lookup_eq_none_iff]
      · by_cases gone : u.status = .missing <;>
          simp [List.filterMap_cons, edit, gone, List.lookup_cons, ih, hit, beq_eq_false_iff_ne.mpr hit]
    · by_cases hit : k = h
      · subst k
        simp [List.filterMap_cons, edit, same]
      · simp [List.filterMap_cons, edit, same, List.lookup_cons, ih, hit, beq_eq_false_iff_ne.mpr hit]

theorem lookup_agrees :
    (change s c).db.table =
      (changeRecord false c.ctx s.db.table c.token c.action c.policy c.stamp c.writes).1 := by
  rw [(mutation_boundary ..).2 rfl]
  unfold change mutateToken
  dsimp only
  cases found : fetch c.ctx s.db.table (c.ctx.digest c.token) with
  | none => rfl
  | some row =>
    have stored := ((lookup_iff ..).mp found).1
    dsimp only
    split
    · funext k
      unfold Records.table at *
      simp only [edited_lookup, stored, afterMutation]
      split
      next eq => subst k; simp [stored]
      · rfl
    · rfl

inductive Write where
  | insert (a : Attempt)
  | modify (c : Change)

def applyWrite : Write → State
  | .insert a => issue s a
  | .modify m => change s m

/-- Count requests eligible for reservation before applying the per-key limit.
    This depends only on inputs, including external failures, not on whether
    a record survived, or even whether encryption succeeded. -/
def eligible (k : String) : Write → Bool
  | .modify _ => false
  | .insert a =>
    let c := a.calls
    a.write.dataKey == k && readyToReserve a.write.req && c.entry && c.authorize &&
      c.identity && c.tokenKey && c.dataKey && c.format && c.reserve

private theorem usage_step (op : Write) (k : String) (limit : s.usage k ≤ attemptLimit) :
    (applyWrite s op).usage k =
      min attemptLimit (s.usage k + if eligible k op then 1 else 0) := by
  cases op with
  | modify m =>
    simp only [applyWrite, eligible, Bool.false_eq_true, if_false, Nat.add_zero, Nat.min_eq_right limit]
    unfold change
    dsimp only
    split
    · rfl
    · split <;> rfl
  | insert a =>
    let b : Attempt := { a with write.usage := s.usage }
    have spec := transition_correct s.db b
    change (transition s.db b).usage k = _
    by_cases same : k = a.write.dataKey
    · subst k
      have iff : IssueFailure.Reserved b.write b.calls ↔
          eligible a.write.dataKey (.insert a) ∧ s.usage a.write.dataKey < attemptLimit := by
        simp [IssueFailure.Reserved, b, eligible, ready_to_reserve_iff,
          and_assoc, and_comm, and_left_comm]
      by_cases h : IssueFailure.Reserved b.write b.calls
      · obtain ⟨ok, below⟩ := iff.mp h
        rw [if_pos ok, Nat.min_eq_right below]
        exact spec.charged h
      rw [spec.uncharged h]
      change s.usage a.write.dataKey = _
      rw [iff] at h
      by_cases ok : eligible a.write.dataKey (.insert a) = true
      · have full := fun lt => h ⟨ok, lt⟩
        rw [if_pos ok]
        have eq : s.usage a.write.dataKey = attemptLimit := Nat.le_antisymm limit (Nat.le_of_not_gt full)
        rw [eq, Nat.min_eq_left (Nat.le_succ _)]
      · rw [if_neg ok, Nat.add_zero, Nat.min_eq_right limit]
    rw [spec.other_keys _ same]
    simp [eligible, Ne.symm same, Nat.min_eq_right limit, b]

theorem usage_exact (ops : List Write) (k : String) (limit : s.usage k ≤ attemptLimit) :
    (ops.foldl applyWrite s).usage k = min attemptLimit (s.usage k + ops.countP (eligible k)) := by
  induction ops generalizing s with
  | nil => simp [Nat.min_eq_right limit]
  | cons op rest ih =>
    have step := usage_step s op k limit
    have bound : (applyWrite s op).usage k ≤ attemptLimit := by rw [step]; omega
    rw [List.foldl_cons, ih _ bound, step, List.countP_cons]
    split <;> omega

private theorem insert_preserves (a : Attempt) (inv : Invariant q s)
    (fresh : a.id ∉ s.db.rows.map TokenEntry.id)
    (config : a.write.schema = q.schema →
      a.write.indexes = q.query.indexes ∧ a.write.tag = q.tag) :
    Invariant q (issue s a) := by
  let b : Attempt := { a with write.usage := s.usage }
  let result := transition s.db b
  have spec := transition_correct s.db b
  obtain ⟨ids, indexed⟩ := preserve_indexes s.db b q inv.ids fresh inv.indexed config
  have bounds (k : String) : s.usage k ≤ result.usage k ∧ result.usage k ≤ attemptLimit := by
    have limit := inv.bounded k
    change s.usage k ≤ (applyWrite s (.insert a)).usage k ∧
      (applyWrite s (.insert a)).usage k ≤ attemptLimit
    rw [usage_step s _ k limit]
    omega
  refine ⟨?_, ids, indexed, fun k => (bounds k).2, ?_⟩
  · change (result.records.entries.map Prod.fst).Nodup
    cases h : result.issued with
    | none => rw [spec.rollback h]; exact inv.hashes
    | some t =>
      have ok : result.issued.isSome = true := by rw [h]; rfl
      obtain ⟨_, _, _, _, free, _⟩ := spec.commit_iff.mp ok
      rw [(spec.publish ok).2.1, List.map_cons, List.nodup_cons]
      refine ⟨?_, inv.hashes⟩
      intro mem
      obtain ⟨e, member, eq⟩ := List.mem_map.mp mem
      exact (bne_iff_ne.mp (List.lookup_eq_none_iff.mp free e member)) eq.symm
  · intro r
    change r ∈ result.records.rows → 0 < result.usage (result.records.versions r.id).dataKey
    have old (mem : r ∈ s.db.rows) := Nat.lt_of_lt_of_le (inv.charged r mem) (bounds _).1
    cases h : result.issued with
    | none => rw [spec.rollback h]; exact old
    | some t =>
      have ok : result.issued.isSome = true := by rw [h]; rfl
      obtain ⟨_, entries, version, keep⟩ := spec.publish ok
      rw [Records.rows, entries, List.map_cons, List.mem_cons]
      rintro (rfl | mem)
      · change 0 < result.usage (result.records.versions b.id).dataKey
        rw [version, spec.charged (spec.commit_iff.mp ok).1]
        exact Nat.zero_lt_succ _
      · have ne : r.id ≠ b.id := fun eq => fresh (List.mem_map.mpr ⟨r, mem, eq⟩)
        rw [keep _ ne]
        exact old mem

/-- Only the storage and configuration contracts constrain the input trace.
    Authorization, write budgets and callback outcomes can vary at every step. -/
def Compatible (q : IndexedQuery) (s : State) : List Write → Prop
  | [] => True
  | .insert a :: rest =>
    a.id ∉ s.db.rows.map TokenEntry.id ∧ (a.write.schema = q.schema →
      a.write.indexes = q.query.indexes ∧ a.write.tag = q.tag) ∧
      Compatible q (issue s a) rest
  | .modify m :: rest => Compatible q (change s m) rest

theorem preserve (ops : List Write) (initial : Invariant q s) (valid : Compatible q s ops) :
    Invariant q (ops.foldl applyWrite s) := by
  induction ops generalizing s with
  | nil => exact initial
  | cons op rest ih =>
    cases op with
    | insert a =>
      obtain ⟨fresh, config, more⟩ := valid
      exact ih _ (insert_preserves q s a initial fresh config) more
    | modify m => exact ih _ (change_preserves q s m initial) valid

theorem reachable (ops : List Write) (valid : Compatible q empty ops) :
    Invariant q (ops.foldl applyWrite empty) :=
  preserve q empty ops (by constructor <;> simp [empty, Records.rows]) valid

/-- Uniqueness and index coverage alone would allow silently dropping a
    bystander. Even a failed issue colliding with its hash must preserve both
    the joined record and the key version and format used for a later read. -/
theorem untouched (ops : List Write) (hash : String) (row : IndexedQuery.Row)
    (found : s.db.table hash = some row)
    (fresh : ∀ a, .insert a ∈ ops → a.id ≠ row.id)
    (other : ∀ m, .modify m ∈ ops → m.ctx.digest m.token ≠ hash) :
    let after := ops.foldl applyWrite s
    after.db.table hash = some row ∧ after.db.versions row.id = s.db.versions row.id := by
  induction ops generalizing s with
  | nil => exact ⟨found, rfl⟩
  | cons op rest ih =>
    have step : (applyWrite s op).db.table hash = some row ∧
        (applyWrite s op).db.versions row.id = s.db.versions row.id := by
      cases op with
      | insert a =>
        exact existing_record s.db { a with write.usage := s.usage } hash row found
          (fresh a List.mem_cons_self).symm
      | modify m =>
        have distinct := (other m List.mem_cons_self).symm
        change (change s m).db.table hash = some row ∧
          (change s m).db.versions row.id = s.db.versions row.id
        rw [lookup_agrees, (mutation_boundary ..).2 rfl]
        unfold mutateToken change
        dsimp only
        cases fetch m.ctx s.db.table (m.ctx.digest m.token) with
        | none => exact ⟨found, rfl⟩
        | some r =>
          dsimp only
          split <;> simp [afterMutation, distinct, found]
    obtain ⟨kept, version⟩ := ih _ step.1
      (fun a mem => fresh a (List.mem_cons_of_mem _ mem))
      (fun m mem => other m (List.mem_cons_of_mem _ mem))
    exact ⟨kept, version.trans step.2⟩

private def attempt (id : String) : Attempt :=
  let w : IndexWrite String :=
    ⟨⟨false, fun _ _ => true, ["city"], by decide, fun _ => false,
      ⟨["city"], by decide, fun _ => .bytes [65]⟩, true⟩,
      [97], ["city"], (valid_schema_iff [97] ["city"] ["city"] (by decide)).mp (by decide),
      fun _ _ => "tag", "key", 3, fun _ => 0⟩
  let token : Token := ⟨List.replicate 64 97, (Token.valid_token_iff _).mp (by decide)⟩
  ⟨"v1", (fun _ => "hash"), w, token, id, 1, {}⟩

private def issuer : Authorizer Nat String := fun req =>
  ⟨req.context == 1 && req.operation == .vault .issue && req.schema == [97] &&
    req.vaultId.isNone && req.fields == ["city"], fun _ => none⟩

#guard (transition empty.db (asIssuer (attempt "a") 1 issuer)).issued.isSome
#guard (transition empty.db (asIssuer (attempt "a") 2 issuer)).issued.isNone

private def mutation (action : Mutation) (writes : Nat) : Write :=
  .modify ⟨(attempt "a").ctx, (attempt "a").token, action, fun _ _ => true, 1, writes⟩

private def trace : List Write :=
  [.insert (attempt "a"), mutation .revoke 1, .insert (attempt "b"),
    mutation .erase 1, mutation .erase 2, .insert (attempt "c")]

private def query : IndexedQuery :=
  ⟨[97], ⟨["city"], ["city"], fun _ => none, "city", [65], true, some .full⟩,
    fun _ _ => "tag", fun _ => ⟨true, some .full, true, fun _ => some .full⟩⟩

/-- A revoked hash rejects insertion until erasure commits. The failed insert
    consumes a reservation, and only the replacement can be found. -/
example : Invariant query (trace.foldl applyWrite empty) ∧
    (trace.foldl applyWrite empty).usage "key" = 3 ∧
    (query.hits (trace.foldl applyWrite empty).db.rows).map TokenEntry.id = ["c"] := by
  refine ⟨reachable query trace ?_, rfl, ?_⟩
  · simp only [trace, mutation, Compatible]
    exact ⟨by decide, fun _ => ⟨rfl, rfl⟩, by decide, fun _ => ⟨rfl, rfl⟩,
      by decide, fun _ => ⟨rfl, rfl⟩, trivial⟩
  · change (query.hits [newRow (attempt "c")]).map TokenEntry.id = ["c"]
    simp only [IndexedQuery.hits, IndexedQuery.candidates, List.filter_cons, List.filter_nil]
    rw [if_pos (by rfl), List.mergeSort]
    rfl

end Azukari.Vault.History
