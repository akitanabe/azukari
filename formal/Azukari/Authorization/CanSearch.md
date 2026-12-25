# CanSearch — Search authorization

English · [日本語](CanSearch.ja.md)

[Azukari.Authorization.CanSearch](CanSearch.lean) · [PHP implementation](../../../src/Core/VaultSearch.php) · [Integration tests](../../../tests/Integration/Shared/VaultSearchTest.php)

## Decision rule

For one `Operation::Search` request, `VaultSearch::canSearch` returns `true` if and only if the [AccessDecision](../../../src/Core/Authorization/AccessDecision.php) allows the operation and explicitly grants `Disclosure::Full` to the requested field.

Rows show `$decision->allowed`. Columns show the permission for the requested field in `$decision->fields`. Each cell gives the return value.

| `allowed` | `Full` | `Masked` | `Denied` | Missing |
| --- | --- | --- | --- | --- |
| `true` | **true** | false | false | false |
| `false` | false | false | false | false |

For example, if the caller searches on `city` and only `building` has a permission, use the **Missing** column even if `building` has `Full`. PHP evaluates `$decision->fields[$field] ?? null` to `null` in this case. Lean represents it as `none`.

## How VaultSearch uses the result

For an indexed field, `VaultSearch::find` requests a separate decision at each level and applies the same table to each decision.

| Check | Record ID | On true | On false |
| --- | --- | --- | --- |
| Schema | `null` | Fetch candidates | Throw `VaultException` before fetching candidates |
| Each non-revoked candidate | Candidate ID | Check `Operation::Resolve` | Skip this candidate |

`Resolve` determines whether the caller may read the record and which fields to disclose. A returned record can therefore hide the very field used to find it. The stored value must still match the query exactly.

## Verification and change review

[CanSearch.lean](CanSearch.lean) models the decision after field lookup. The theorem `can_search_iff` proves that `canSearch` returns `true` exactly when `SearchPermitted` holds across all eight inputs.

| If you change this part of the table | Review this guarantee |
| --- | --- |
| `allowed = false` row | `denied_operation_cannot_search` |
| `Masked` column | `masked_cannot_search` |
| `Denied` column | `denied_field_cannot_search` |
| Missing column | `unspecified_cannot_search` |

The proof covers the Boolean decision only. The [Integration test](../../../tests/Integration/Shared/VaultSearchTest.php) calls `searchExact` with all eight inputs at each level while allowing the other level. It checks the observable PHP behavior, including the difference between throwing an exception and skipping a candidate.

The Markdown tables are maintained by hand. When a cell changes, update both language versions and review the Lean specification, model, affected guarantees, PHP implementation, and test expectations together.

Run from the repository root with the [pinned Lean toolchain](../../lean-toolchain) and PHP development dependencies installed.

```sh
(cd formal && lake build)
vendor/bin/pest tests/Integration/Shared/VaultSearchTest.php --group Azukari.Authorization.CanSearch
```
