# Repository Guidelines

## Project Structure

Azukari is a PHP library for storing and selectively disclosing confidential records. The Composer namespace `Azukari\` maps to `src/`. The library APIs live in `src/Core/`, with supporting code in `Authorization/`, `Cryptography/`, `Record/`, and `Storage/`. Keep application-specific schemas, wrappers, and migrations in `example/`. Keep database-free tests in `tests/Unit/`. Put common behavior in `tests/Integration/Shared/` and apply `beforeEach()->with('databases')` to each file. Keep driver-specific tests in `tests/Integration/Sqlite/` and `tests/Integration/Mysql/`. Database fixtures live in `tests/Support/`. The Integration suite also includes SQLite-backed application examples in `tests/Example/`.

## Design Responsibilities

Keep these responsibilities separate. Azukari provides `Vault` and `VaultSearch`. Applications define TypedVault and VaultDTO.

- **Vault** issues, resolves, revokes, and erases records through tokens. At issuance, it stores configured search index entries with the record.
- **VaultSearch** checks search permission, verifies exact, prefix and suffix matches on indexed fields, and streams authorized `ProtectedRecord` objects.
- **TypedVault** binds the request's `AccessContext` and delegates domain operations such as `findByPostalCode()` to library APIs.
- **VaultDTO** exposes `ProtectedRecord` fields under domain names and conveys each field's value and disclosure state through `DisclosureValue`.

## Formal Verification

When adding a formal module or changing behavior covered by Lean, follow the [formal verification workflow](formal/README.md) ([日本語](formal/README.ja.md)). Treat the Lean specification as authoritative and use the full module name for Pest groups. Review dependent modules and PHP callers to identify the affected proofs and tests.

Choose module boundaries, proof techniques, work order, and internal refactors independently. Fix an unambiguous implementation defect after reproducing it with a failing test. Ask the user to decide ambiguous requirements, security design choices, or breaking public API changes before making the affected change. Continue independent work while waiting.

## Development Commands

Use PHP 8.5 or later with Composer, mbstring, OpenSSL, PDO, and PDO SQLite. The dev container in `.devcontainer/` also provides a MySQL service for integration testing.

- `composer install` installs dependencies and development tools.
- `vendor/bin/pest` runs the test suite. Select a suite with `--testsuite=Unit` or `--testsuite=Integration`. Run `vendor/bin/pest --testsuite=Integration` with `VAULT_MYSQL_TEST_DSN` unset to run all SQLite tests and skip MySQL.
- `composer test:mutation` runs the full mutation check with CLI Xdebug and both databases.
- `vendor/bin/phpstan analyse` checks `src/` and `example/` at the configured maximum level.
- `vendor/bin/mago fmt --check src example tests` checks formatting. Drop `--check` to apply it.
- `vendor/bin/mago lint src example tests` runs lint checks.

## Coding Style

Use four spaces, `declare(strict_types=1);`, and filenames that match their PascalCase class names. Use camelCase for methods and properties. Keep deterministic calculations separate from side effects such as database writes, randomness, and time. Document public contracts and caller obligations.

Use comments to explain why a plausible alternative would fail or which guarantee it would weaken. Keep the explanation brief. Omit or remove comments that merely restate the code. Preserve PHPDoc type information, public API contracts, and assumptions needed to interpret proofs.

## Testing

Use Pest with behavior-focused `it('...')` descriptions in `*Test.php` files. For behavior changes, start with a failing test, make it pass, then refactor. Cover observable results through public APIs, including authorization and field disclosure when affected.

MySQL tests require PDO MySQL and `VAULT_MYSQL_TEST_DSN`, `VAULT_MYSQL_TEST_USER`, and `VAULT_MYSQL_TEST_PASSWORD`. Use an empty, dedicated database because the tests create and drop tables.

Follow the [mutation testing policy](docs/testing.md). Detect every Must mutation and maintain at least 90% after reviewed May Skip exclusions. Keep Should mutations in the denominator. Treat new survivors as Must until reviewed. Document each exclusion, recheck it when the contract changes, and report both raw and adjusted counts. A skipped test or timeout invalidates the run.

## Verification Schedule

- **For each change**, build the affected Lean modules and run the relevant Pest groups or test files. Intermediate commits can follow once these checks pass.
- **Before completing the task**, consider all changes across its commits. Run the full Pest suite with SQLite and MySQL, PHPStan, and both Mago checks. Run the full Lean build and mutation tests at this stage, with the exceptions below.
- **Lean-only changes** can skip mutation testing. **PHP-only changes** can skip the full Lean build if the specification is unaffected. For **documentation-only changes**, review the diff, links, and commands. Code checks are normally unnecessary.

## Commits and Pull Requests

Commit each requirement or related set of modules locally after the per-change checks pass. Use a short imperative subject in English, such as “Split vault tests by behavior.” Push or open a pull request only when explicitly requested. Explain the motivation in the commit body when it needs context. In pull requests, summarize the behavior change, link the relevant issue when one exists, and list the checks you ran. Call out public API or migration changes and update both READMEs when user-facing examples change.
