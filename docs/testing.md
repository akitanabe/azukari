# Mutation testing

Use mutation testing to identify regressions that the suite would miss. Classify each surviving or uncovered mutation by its effect on callers and store implementations. Avoid changing production code or copying implementation details into tests solely to improve the score.

## Review policy

| Priority | Effect | Action |
| --- | --- | --- |
| Must | Changes authorization, confidentiality, payload compatibility, data integrity, transaction boundaries or a public API contract | Detect every mutation. A single survivor fails the check. |
| Should | Preserves results but causes extra queries or loses useful diagnostics | Add a test where practical. Document any remaining impact and keep the mutation in the denominator. |
| May Skip | Equivalent behavior or an implementation detail that leaves the contract and protected properties intact | Exclude only individually reviewed mutations with a documented rationale. |

Treat unclassified mutations as Must. Difficulty reproducing a case, missing coverage and the current score never justify an exclusion. Prefer tests of public behavior, persisted data, exceptions and store contracts. Put database-free tests in `tests/Unit/` and behavior shared by both drivers in `tests/Integration/Shared/`.

## Running the check

Rebuild the [development container](../.devcontainer/Dockerfile) after changing its PHP configuration. The base image includes Xdebug. Its modes are off by default and the Composer script sets `XDEBUG_MODE=coverage` for this run. Outside the container, install Xdebug for PHP CLI.

Set `VAULT_MYSQL_TEST_DSN`, `VAULT_MYSQL_TEST_USER` and `VAULT_MYSQL_TEST_PASSWORD` for an empty, dedicated MySQL database. Tests create and drop tables. Run the following command from the repository root.

```sh
composer test:mutation
```

Pest applies its default mutators to all of `src/` and runs Unit and Integration tests serially with SQLite and MySQL, without the mutation cache. The [mutation check](../tests/Support/MutationCheck.php) preserves Pest's original score and reports supplemental detections, counts before and after exclusions, and missed Must mutations.

Xdebug cannot associate constant declarations with individual tests. For the following uncovered mutations, the check runs the generated mutant in a separate Pest process. It verifies the case count and expected failure type in the JUnit report before counting a detection.

| Constants | Mutations | Test group and contract |
| --- | --- | --- |
| `NONCE_LENGTH`, `TAG_LENGTH` | Each ±1, four total | `payload-compatibility` reads a fixed version 1 payload with its original context. Regenerating it during the test would hide format changes. |
| `MAX_ENCRYPTION_ATTEMPTS` | ±1, two total | `encryption-limit` verifies that attempt 16,777,216 succeeds and the next fails across connections on both SQLite and MySQL. |

## Acceptance criteria

- Detect every Must mutation. The initial adjusted target is **100%**. Maintain at least **90%** before rounding.
- Generate the full set of mutations. Calculate the adjusted score by dividing detections by generated mutations after removing reviewed May Skip entries from both counts.
- A failed or skipped baseline test, timeout or incomplete run invalidates the measurement. Pest counts timeouts as detections. Investigate and repeat the run with a fresh, empty test database.
- Revisit exclusions when the implementation or contract changes. Compare changes to tools or scope on the same commit.

## Reviewed mutations

Only the following eight mutations qualify as May Skip. Paths are relative to `src/Core/`. The check matches each entry by relative path, operator and hash of the Pest diff. A changed diff or an entry that no longer survives fails the check and requires review.

| Location | Mutation | Count | Rationale |
| --- | --- | ---: | --- |
| `Storage/MysqlVaultStore.php` autocommit check | `RemoveBooleanCast` | 1 | The following `!` performs the same boolean conversion. Tests still require rejection when autocommit is off. |
| `Storage/PdoRecordLookup.php` chunk size | 500 to 499 or 501 | 2 | Both fit SQLite's older 999-parameter limit including two fixed parameters. The contract covers results and order and allows tuning the chunk size. |
| Same file, `array_fill` starting index | 0 to −1 or 1 | 2 | `implode` ignores keys, preserving the number and order of SQL placeholders. |
| `Token.php` debug output | `RemoveArrayItem`, `AlwaysReturnEmptyArray` | 2 | An empty array keeps the token secret. The contract leaves the redaction label unspecified. |
| `Vault.php` issuance | Replace the `BlindIndexStore` check with true | 1 | The constructor validates the store and index keys together. A non-null read-only index key provider guarantees a compatible store. Constructor validation remains Must. |

Three Should mutations replace batch lookup with individual reads, omit hash deduplication or remove the generic exception message. Tests detect all three. Passing nonconsecutive keys to the batch store violates its list contract and remains Must.

## Reviewing new survivors

1. Inspect the Pest diff and find an input or state that exposes the change. Confirm the expected behavior and test the missing case.
2. For a Should or May Skip classification, record the impact and rationale here. Add the relative path, operator and diff hash printed by the check to the corresponding list in `tests/Support/MutationCheck.php`. Avoid excluding whole files or operators.
3. Run `composer test:mutation` again. Check the counts before and after exclusions, the adjusted score and the number of missed Must mutations.

## Baseline

| Stage | Detected / total | Score |
| --- | ---: | ---: |
| Pest before test expansion | 274 / 317 | 86.44% |
| Pest after test expansion | 303 / 317 | 95.58% |
| Including supplemental runs, before exclusions | 309 / 317 | 97.48% |
| After eight May Skip exclusions | 309 / 309 | **100.00%** |

Measured with PHP 8.5.14, Xdebug 3.5.1, SQLite 3.46.1, MySQL 8.4.13, Pest 5.5.0 and pest-plugin-mutate 5.0.2. All 175 tests passed with no skips or timeouts.
