# CanSearch — Search authorization

English · [日本語](CanSearch.ja.md)

[Azukari.Authorization.CanSearch](CanSearch.lean) · [PHP implementation](../../../src/Core/VaultSearch.php) · [Integration tests](../../../tests/Integration/Shared/VaultSearchTest.php)

## Why search and disclosure are separate

A caller can test a guess about a hidden value by searching for it and observing whether a record appears. Masking the returned field leaves that signal visible. Review search access independently of what the caller may see when reading a record.

## Scope of the proof

The model starts after the authorizer has returned a decision and PHP has looked up the requested field. It assumes those inputs are correct. The proof covers the decision itself. The Integration tests exercise how the caller handles denial at schema and row level. The proof does not establish that the policy is appropriate or that search results reveal no information.

[Development and verification workflow](../../README.md)
