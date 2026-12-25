import Azukari.Storage.EncryptionUsage

namespace Azukari.Storage.SqliteSettings

/-- SQLite result metadata for direct column references. An explicit SQL
    alias has precedence over both column name pragmas. Assume natural
    or lowercase PDO names and the lowercase aliases used by the store. -/
structure Naming where
  full : Bool
  short : Bool

def resultName (n : Naming) (table qualifier column : String) (alias : Option String) : String :=
  match alias with
  | some name => name
  | none => if n.full then table ++ "." ++ column
            else if n.short then column else qualifier ++ "." ++ column

/-- The two SELECT lists in PdoRecordLookup, in associative fetch order. -/
def selection (byToken : Bool) : List (String × String) :=
  (if byToken then [("t", "token_hash")] else []) ++
  [("t", "id"), ("t", "revoked_at"), ("p", "payload"), ("p", "key_version"), ("p", "format_version")]

theorem lookup_names (n : Naming) (tables : String → String) (byToken : Bool) :
    (selection byToken).map (fun (t, k) => resultName n (tables t) t k (some k)) =
    (if byToken then ["token_hash"] else []) ++
      ["id", "revoked_at", "payload", "key_version", "format_version"] := by
  cases byToken <;> rfl

/-- Assume an atomic, successful SQL execution. The conditional UPSERT
    returns a row exactly when it inserts or increments. A driver may also
    report a change count. It must not decide whether to encrypt. -/
structure Reply where
  returning : List Nat
  rowCount : Nat

def upsert (usage : Usage) (key : String) (reported : Nat) : Usage × Reply :=
  let n := usage key
  if n < attemptLimit then
    (fun k => if k = key then n + 1 else usage k, ⟨[n + 1], reported⟩)
  else (usage, ⟨[], reported⟩)

def reserve (usage : Usage) (key : String) (reported : Nat) : Usage × Bool :=
  let (after, reply) := upsert usage key reported
  (after, !reply.returning.isEmpty)

theorem reservation_agrees (usage : Usage) (key : String) (reported : Nat) :
    reserve usage key reported = reserveAttempt usage key := by
  by_cases below : usage key < attemptLimit
  · simp only [reserve, upsert, reserveAttempt, if_pos below, beq_iff_eq]
    exact Prod.ext (by funext k; by_cases same : k = key <;> simp [same]) rfl
  · simp [reserve, upsert, reserveAttempt, below]

theorem independent_of_count (usage : Usage) (key : String) (reported : Nat) :
    ReservationCorrect usage key (reserve usage key reported).1 (reserve usage key reported).2 := by
  rw [reservation_agrees]
  exact reservation_correct ..

example : resultName ⟨true, false⟩ "vault_tokens" "t" "id" none = "vault_tokens.id" := rfl
example : resultName ⟨true, false⟩ "vault_tokens" "t" "id" (some "id") = "id" := rfl
example : (reserve (fun _ => 0) "k" 0).2 = true := rfl
example : (reserve (fun _ => attemptLimit) "k" 1).2 = false := rfl

end Azukari.Storage.SqliteSettings
