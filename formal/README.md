# Developing with Lean 4

English · [日本語](README.ja.md)

For behavior covered by formal verification, **the Lean specification is the source of truth**. A proof establishes that the model satisfies the specification under its stated assumptions. Pest tests check how the PHP implementation behaves through its public API.

## Scope and proof quality

Prioritize Azukari's decisions about access, disclosure, and record state. Compose the small proofs to check guarantees across operations. State what the model expects from callers, policy decisions, masks, and storage. Treat the PHP runtime, database engine, and cryptographic libraries as external dependencies. A model of a transaction, for example, relies on the store honoring its rollback contract.

Write the requirement independently of the algorithm. Keep important invariants as separate theorems. Show that the assumptions can hold and cover success, rejection, and boundary cases. A proof with impossible assumptions cannot justify a behavior. Identify the PHP operation and observable outcomes that correspond to the model.

## Decisions and commits

Choose module boundaries, proof techniques, work order, and internal refactors as needed. When the implementation clearly violates an established requirement, reproduce it with a failing test and fix it. Ask the user before deciding an ambiguous requirement, changing a security policy, or breaking a public API. Continue work that does not depend on that decision.

Commit each verified requirement or related set of modules locally once the checks for that change pass. Reserve full verification for task completion. Use a short imperative English subject. Push or open a pull request only on explicit request.

## Add a module

1. **Identify one decision or state transition.** Start with a small, independently testable requirement. For existing PHP code, compare its behavior with the intended requirement before formalizing it.
2. **Specify the requirement.** Define the inputs, assumptions, and required properties in Lean. For example, [CanSearch.lean](Azukari/Authorization/CanSearch.lean) expresses the permission rule as the proposition `SearchPermitted`.
3. **Model the behavior.** Define the operation separately, as in `canSearch`. Import existing modules and reuse their guarantees. When composing operations, check that each step meets the next step's assumptions.
4. **Prove the properties.** Connect the model to the specification, as in `can_search_iff`. Include examples that satisfy the assumptions and exercise both success and rejection where applicable. Import the module from [Azukari.lean](Azukari.lean) so the default build checks it.
5. **Test and implement in PHP.** Give the Pest test a behavior-focused name and use the full Lean module name as its group. Cover all input combinations when practical. For behavior changes, confirm the test fails before updating PHP, then make it pass and refactor.

## Change a requirement

- Trace imports back to dependent modules and check PHP callers and tests. For example, a change to [CanSearch](Azukari/Authorization/CanSearch.md) affects both schema and row checks.
- Change the Lean specification first. Build the affected modules against the existing model, then update the model and rerun the proofs. Investigate failures before changing theorem statements.
- Explain any lost guarantee or stronger assumption and its impact in the change description. Never weaken a claim just to make a proof pass. Review the specification, proofs, tests, and PHP changes together.

## What to document

Use the full module name as the identifier. Add adjacent `<Module>.md` and `<Module>.ja.md` only when maintainers need context such as design rationale, security risks, or limits of the model. Update both languages together. Avoid copying decision tables, theorem lists, or import graphs by hand. Shared architectural context can live in the repository's `docs/` directory when needed.

## For each change

Use the [pinned Lean toolchain](lean-toolchain) and the [PHP dependencies](../README.md). Run these commands from the repository root, replacing the module name in both commands with the one under review.

```sh
(cd formal && lake build Azukari.Authorization.CanSearch)
vendor/bin/pest --group Azukari.Authorization.CanSearch
```

Confirm that the group ran the expected cases. Check for unfinished proofs (`sorry`, `admit`) and avoid introducing new axioms. A successful build alone does not rule out placeholders. Run any other Pest tests affected by the change.

Run `bash formal/check-groups.sh` to compare module imports with the groups discovered by Pest and list cases outside those groups. When reviewing an existing test, assign a module only if the test exercises a property it models. Leave checks of external behavior ungrouped unless they also check a modeled property.

## Before completing the task

Apply the [repository checks](../AGENTS.md#verification-schedule) to the combined changes across all commits. Run the full Pest suite with SQLite and MySQL, PHPStan, and both Mago checks.

- Run `(cd formal && lake build)` to check all proofs. You can skip this for PHP-only changes that leave the specification unchanged.
- Run `composer test:mutation` following the [mutation testing policy](../docs/testing.md). You can skip this for Lean-only changes.

For documentation-only changes, reviewing the diff, links, and commands is normally sufficient.
