import Azukari.Search.AffixIndex
import Azukari.Storage.ReadSnapshot
import Azukari.Vault.TokenAnchor

namespace Azukari.Search.StreamingSearch

open Azukari.Authorization Azukari.Record Azukari.Vault

/-!
Advancing VaultSearch observes the policy decisions made at each visit.
Buffering a candidate grants no permission to decrypt it. The input ends
at exhaustion or just before a failed store fetch, including rejection of
a caller transaction started between pages. A failed observation represents
VaultException and retains the results already yielded.
-/

inductive Stop where
  | paused | exhausted | failed
  deriving BEq

structure Observation where
  yielded : List ProjectedRecord
  stop : Stop
  visited : Nat
  deriving BEq

/-- Modes share the same disclosure and iteration rules. The final predicate
    compares the full search term, independently of the stored tag. -/
abbrev Matches := StoredField → Bool

def Permitted (r : Candidate) : Prop :=
  Eligible r.revoked (SearchPermitted r.searchAllowed r.permission) r.resolveAllowed

def Projects (q : Query) (matchesField : Matches) (r : Candidate) (view : ProjectedRecord) : Prop :=
  Permitted r ∧ matchesField (r.payload q.field) = true ∧
    RecordProjectionCorrect q.fields r.payload r.permissions q.masks view

/-- All qualifying rows in a successful prefix, in order. Later failures
    and early termination must preserve this prefix. -/
inductive Prefix (q : Query) (matchesField : Matches) : Attempts → List ProjectedRecord → Prop where
  | empty : Prefix q matchesField [] []
  | skip {r c rest out} :
      (Permitted r → matchesField (r.payload q.field) = false) →
      Prefix q matchesField rest out → Prefix q matchesField ((r, c) :: rest) out
  | emit {r c rest view out} :
      Projects q matchesField r view →
      Prefix q matchesField rest out → Prefix q matchesField ((r, c) :: rest) (view :: out)

variable (q : Query) (m : Matches) (c : SearchCalls)

/-- Demand counts requested yields, not scanned rows or the SQL page size. -/
def consume (storeOK : Bool) : Attempts → Nat → Observation
  | _, 0 => ⟨[], .paused, 0⟩
  | [], _ + 1 => ⟨[], if storeOK then .exhausted else .failed, 0⟩
  | (r, calls) :: rest, n + 1 =>
    match (inspectWith q m r calls).2 with
    | none => ⟨[], .failed, 1⟩
    | some keep =>
      let tail := consume storeOK rest (if keep then n else n + 1)
      let out := if keep then discloseRecord q.fields r.payload r.permissions q.masks :: tail.yielded
                 else tail.yielded
      ⟨out, tail.stop, tail.visited + 1⟩

/-- For affix queries, q.indexes is AffixIndex.selectable for the mode and
    term. prepareSearch includes schema authorization and tag generation. -/
def observe (rows : Attempts) (demand : Nat) : Observation :=
  if demand = 0 then ⟨[], .paused, 0⟩
  else if prepareSearch q c then consume q m c.storeOK rows demand
  else ⟨[], .failed, 0⟩

theorem lazy_start (rows : Attempts) :
    observe q m c rows 0 = ⟨[], .paused, 0⟩ := rfl

theorem rejected (rows : Attempts) (n : Nat) (denied : prepareSearch q c = false) :
    observe q m c rows (n+1) = ⟨[], .failed, 0⟩ := by
  simp [observe, denied]

def views (rows : Attempts) : List ProjectedRecord :=
  ((rows.map Prod.fst).filter (accepts q m)).map fun r =>
    discloseRecord q.fields r.payload r.permissions q.masks

/-- Even a failing or paused iterator may expose only the complete, authorized
    projection of the successfully visited prefix. -/
theorem observed_prefix (rows : Attempts) (demand : Nat) :
    let result := observe q m c rows demand
    ∃ n ≤ result.visited, Prefix q m (rows.take n) result.yielded := by
  unfold observe
  split
  · exact ⟨0, Nat.zero_le _, .empty⟩
  split
  · suffices h : ∀ count : Nat, ∃ n ≤ (consume q m c.storeOK rows count).visited,
        Prefix q m (rows.take n) (consume q m c.storeOK rows count).yielded from h demand
    induction rows with
    | nil =>
      intro count
      cases count <;> exact ⟨0, Nat.zero_le _, .empty⟩
    | cons head rest ih =>
      obtain ⟨r, calls⟩ := head
      intro count
      cases count with
      | zero => exact ⟨0, Nat.zero_le _, .empty⟩
      | succ k =>
        cases hit : (inspectWith q m r calls).2 with
        | none =>
          simp only [consume, hit]
          exact ⟨0, Nat.zero_le _, .empty⟩
        | some keep =>
          have ok := ((visit_with_iff ..).mp hit).2
          have grants : keep = true ↔ Permitted r ∧ m (r.payload q.field) = true := by
            simp [← ok, accepts, Permitted, can_decrypt_candidate_iff]
          obtain ⟨n, bound, tail⟩ := ih (if keep then k else k+1)
          simp only [consume, hit]
          refine ⟨n+1, Nat.succ_le_succ bound, ?_⟩
          cases keep
          · exact .skip (by simpa using grants) tail
          · exact .emit ⟨(grants.mp rfl).1, (grants.mp rfl).2, disclose_record_correct ..⟩ tail
  · exact ⟨0, Nat.zero_le _, .empty⟩

theorem decryption_authorized (r : Candidate) (calls : Calls)
    (started : prepareSearch q c = true) (called : Event.decrypt ∈ (inspectWith q m r calls).1) :
    SearchEligible q.indexes q.field q.searchAllowed q.permission ∧ Permitted r := by
  simp only [prepareSearch, Bool.and_eq_true, can_start_search_iff] at started
  exact ⟨started.1.1.2, (decrypt_after_grants_with q m r calls called).1⟩

def VisitsSucceed (rows : Attempts) : Prop :=
  ∀ rc ∈ rows, ReachedCallsSucceed (accepts q m rc.1 = true) rc.1 rc.2

/-- If the consumer asks for one more result than a successful prefix
    provides, effects in the suffix cannot withdraw that prefix. -/
private theorem consume_append (pre rest : Attempts) (storeOK : Bool) (n : Nat)
    (ok : VisitsSucceed q m pre) :
    consume q m storeOK (pre ++ rest) ((views q m pre).length + n + 1) =
      let tail := consume q m storeOK rest (n+1)
      ⟨views q m pre ++ tail.yielded, tail.stop, pre.length + tail.visited⟩ := by
  induction pre with
  | nil => simp [views]
  | cons h pre ih =>
    obtain ⟨r,calls⟩ := h
    have result := (visit_with_iff q m r calls _).mpr ⟨ok _ List.mem_cons_self, rfl⟩
    specialize ih (fun rc mem => ok rc (List.mem_cons_of_mem _ mem))
    have head : views q m ((r, calls) :: pre) =
        if accepts q m r then discloseRecord q.fields r.payload r.permissions q.masks :: views q m pre
        else views q m pre := by
      cases keep : accepts q m r <;> simp [views, List.filter_cons, keep]
    cases keep : accepts q m r <;>
      simp only [head, keep, Bool.false_eq_true, if_false, if_true, List.cons_append, List.length_cons,
        consume, result, Nat.succ_add, ih, Nat.add_zero, Nat.zero_add, Nat.add_succ]

theorem complete (rows : Attempts) (start : prepareSearch q c = true) (ok : VisitsSucceed q m rows) :
    observe q m c rows ((views q m rows).length + 1) =
      ⟨views q m rows, if c.storeOK then .exhausted else .failed, rows.length⟩ := by
  simpa [observe, start, consume] using consume_append q m rows [] c.storeOK 0 ok

theorem row_error (pre rest : Attempts) (r : Candidate) (calls : Calls)
    (start : prepareSearch q c = true) (ok : VisitsSucceed q m pre)
    (bad : ¬ReachedCallsSucceed (accepts q m r = true) r calls) :
    observe q m c (pre ++ (r, calls) :: rest) ((views q m pre).length + 1) =
      ⟨views q m pre, .failed, pre.length + 1⟩ := by
  have failure : (inspectWith q m r calls).2 = none := by
    cases h : (inspectWith q m r calls).2 with
    | none => rfl
    | some keep => exact (bad ((visit_with_iff ..).mp h).1).elim
  simpa [observe, start, consume, failure] using
    consume_append q m pre ((r, calls) :: rest) c.storeOK 0 ok

/-- No visit to rest, even if the next row would fail. -/
theorem early_stop (pre rest : Attempts) (r : Candidate) (calls : Calls)
    (start : prepareSearch q c = true) (ok : VisitsSucceed q m pre)
    (hit : (inspectWith q m r calls).2 = some true) :
    observe q m c (pre ++ (r, calls) :: rest) ((views q m pre).length + 1) =
      ⟨views q m pre ++ [discloseRecord q.fields r.payload r.permissions q.masks],
       .paused, pre.length + 1⟩ := by
  simpa [observe, start, consume, hit] using
    consume_append q m pre ((r, calls) :: rest) c.storeOK 0 ok

/-- A successful full iteration agrees with the original exact-match proofs.
    runSearch describes full collection and omits any partial trace. -/
theorem exact_collected (rows : Attempts) (out : List ProjectedRecord)
    (ok : runSearch q c rows = some out) :
    observe q (fun v => matchesExact v q.value) c rows (out.length + 1) =
      ⟨out, .exhausted, rows.length⟩ := by
  obtain ⟨⟨boundary, approved, schema, utf8, tag, store, calls⟩, result⟩ := (run_search_iff ..).mp ok
  have allowed := (can_start_search_iff ..).mpr schema
  have start : prepareSearch q c = true := by
    unfold Storage.MayEnter at boundary
    simp [prepareSearch, boundary, approved, allowed, utf8, tag]
  have good : VisitsSucceed q (fun v => matchesExact v q.value) rows := by
    intro rc mem
    have done := (visit_result_iff q rc.1 rc.2 _).mpr ⟨calls rc mem, rfl⟩
    exact ((visit_with_iff q (fun v => matchesExact v q.value) rc.1 rc.2 _).mp done).1
  simp only [searchExact, allowed, if_true, Option.some.injEq] at result
  rw [← result]
  simpa [store, views, accepts, selectCandidate] using complete q _ c rows start good

/-- Affix candidates must match the whole term even if the index uses fewer code points. -/
theorem affix_projection (decode : List UInt8 → List Char) (kind : AffixIndex.Kind)
    (term : List Char) (row : Candidate) (view : ProjectedRecord)
    (ok : Projects q (AffixIndex.storedCheck decode kind term) row view) :
    Permitted row ∧ (∃ bytes, row.payload q.field = .bytes bytes ∧
      AffixIndex.Match kind term (decode bytes)) ∧
      RecordProjectionCorrect q.fields row.payload row.permissions q.masks view :=
  ⟨ok.1, (AffixIndex.storedCheck_iff ..).mp ok.2.1, ok.2.2⟩

open TokenAnchor
open Storage.ReadSnapshot (drain drain_complete)

variable (links : String → Option String)

abbrev Row := IndexedQuery.Row

/-- Each fetch sees a fresh statement snapshot for this schema and tag.
    IDs are unique nonempty strings in database order, so the initial
    empty cursor is modeled as none. The PDO store uses size 100. -/
def page (db : Anchors) (rows : List Row) (cursor : Option String) (size : Nat) : List Row :=
  ((rows.filter (visible db links)).filter fun r =>
    cursor.all fun id => decide (id < r.id)).take size

theorem page_active (db : Anchors) (rows : List Row) (cursor : Option String) (size : Nat)
    (r : Row) (hit : r ∈ page links db rows cursor size) :
    r ∈ rows ∧ r.stored.status = .active ∧
    ∀ id, links r.id = some id → db id = .active := by
  have stored := (List.mem_filter.mp (List.mem_of_mem_take hit)).1
  simpa [visible, effective_active_iff] using stored

/-- A paused generator keeps its current buffer. The next fetch observes
    the new statement state, so revocation excludes the row then. -/
theorem after_revocation (old current : Anchors) (before now : List Row)
    (cursor next : Option String) (size : Nat) (id : String)
    (stopped : (∀ r ∈ now, r.id = id → r.stored.status ≠ .active) ∨
      ∃ a, links id = some a ∧ current a ≠ .active) :
    let buffered := page links old before cursor size
    let drained := drain (some old) buffered
    drained.1 = buffered ∧
      ∀ r ∈ page links (Storage.ReadSnapshot.visible drained.2 current) now next size, r.id ≠ id := by
  simp only [drain_complete, Storage.ReadSnapshot.visible, Option.getD_none, true_and]
  intro r returned same
  obtain ⟨member, active, live⟩ := page_active links current now next size r returned
  rcases stopped with revoked | ⟨a, bound, inactive⟩
  · exact revoked r member same active
  · exact inactive (live a (same.symm ▸ bound))

/-- On stable, strictly ordered candidate snapshots, continuing after the
    final fetched ID cannot repeat earlier candidates or skip the next one. -/
theorem resume (db : Anchors) (rows pre : List Row) (last : Row) (rest : List Row)
    (size : Nat) (same : rows.filter (visible db links) = pre ++ last :: rest)
    (sorted : (pre ++ last :: rest).Pairwise fun a b => a.id < b.id) :
    page links db rows (some last.id) size = rest.take size := by
  obtain ⟨_, right, before⟩ := List.pairwise_append.mp sorted
  have gone : (pre.filter fun r => decide (last.id < r.id)) = [] := by
    apply List.filter_eq_nil_iff.mpr
    intro r mem hit
    exact String.lt_asymm (before r mem last List.mem_cons_self) (of_decide_eq_true hit)
  have ahead : (rest.filter fun r => decide (last.id < r.id)) = rest := by
    exact List.filter_eq_self.mpr fun r mem => decide_eq_true ((List.pairwise_cons.mp right).1 r mem)
  simp [page, same, List.filter_append, gone, String.lt_irrefl, ahead]

private def query : Query := ⟨["city"], ["city"], fun _ => none, "city", [65], true, some .full⟩
private def row : Candidate :=
  ⟨false, true, some .full, true, fun _ => none, fun _ => .bytes [65, 66]⟩

private def startsA : Matches :=
  AffixIndex.storedCheck (fun bs => bs.map (fun b => Char.ofNat b.toNat)) .starts ['A']

private def sample (setup : SearchCalls) (demand : Nat) :=
  observe query startsA setup
    [({ row with resolveAllowed := false }, { decryptOK := false }),
     (row, {}), (row, { decryptOK := false })] demand

#guard sample { inTransaction := true } 0 == ⟨[], .paused, 0⟩
#guard sample { inTransaction := true } 1 == ⟨[], .failed, 0⟩
#guard sample {} 1 == ⟨[[("city", ⟨.denied, .unavailable, none⟩)]], .paused, 2⟩
#guard sample {} 2 == ⟨[[("city", ⟨.denied, .unavailable, none⟩)]], .failed, 3⟩

#guard observe query startsA {} [(row, {})] 2 ==
  ⟨[[("city", ⟨.denied, .unavailable, none⟩)]], .exhausted, 1⟩
#guard observe query startsA { storeOK := false } [(row, {})] 2 ==
  ⟨[[("city", ⟨.denied, .unavailable, none⟩)]], .failed, 1⟩

private def entry (id : String) : Row :=
  ⟨id, [97], "v1", ⟨Storage.storedRows ["tag"], none⟩, fun _ => .bytes [65]⟩

example : page (fun _ => some "a") (fun _ => .active) [entry "1", entry "2"] none 1 =
    [entry "1"] := rfl
example : page (fun _ => some "a") (fun _ => .revoked 1) [entry "1", entry "2"] (some "1") 1 =
    [] := rfl

end Azukari.Search.StreamingSearch
