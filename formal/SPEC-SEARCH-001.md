# SPEC-SEARCH-001 Search authorization

English · [日本語](SPEC-SEARCH-001.ja.md)

[VaultSearch::canSearch](../src/Core/VaultSearch.php) permits a search if and only if both conditions hold.

1. The [AccessDecision](../src/Core/Authorization/AccessDecision.php) for `Operation::Search` has `allowed` set to `true`.
2. The same decision explicitly grants `Disclosure::Full` to the requested field in `fields`.

Granting `Full` to another field does not authorize a search on the requested field.
If the requested field is missing, PHP evaluates `$decision->fields[$field] ?? null` to `null`, which Lean represents as `none`.

| allowed | Full | Masked | Denied | Missing |
| --- | --- | --- | --- | --- |
| true | Allow | Deny | Deny | Deny |
| false | Deny | Deny | Deny | Deny |

## How the caller handles denial

[VaultSearch::find](../src/Core/VaultSearch.php) applies the same rule at two levels.

- **Schema level** — The record ID is `null`. If authorization fails, `find` throws a `VaultException` before fetching candidates.
- **Row level** — For each candidate that has not been revoked, `find` checks authorization using the record ID. It skips any candidate that fails the check.

A separate `Operation::Resolve` decision controls which fields the caller may see.

## Verification scope

The [Lean 4 model](Azukari/Authorization/CanSearch.lean) covers the decision after the requested field's permission has been looked up.
For all eight input combinations, `can_search_iff` proves that `canSearch` returns `true` if and only if `SearchPermitted` holds.
Separate theorems cover denial when the operation is disallowed or the field permission is `Masked`, `Denied`, or missing.

The proof excludes PHP execution, policy correctness, candidate retrieval, revocation, record resolution, and value matching.

The [Integration test](../tests/Integration/Shared/VaultSearchTest.php) exercises all eight combinations through the public `searchExact` API at each level while granting access at the other level.
It grants `Full` to `building` while searching on `city` to detect checks against the wrong field.

## Running the checks

[lean-toolchain](lean-toolchain) pins the Lean 4 version. With Elan and the PHP development environment installed, run these commands from the repository root.

```sh
(cd formal && lake build)
vendor/bin/pest tests/Integration/Shared/VaultSearchTest.php --filter SPEC-SEARCH-001
```
