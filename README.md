# Azukari

English · [日本語](README.ja.md)

Azukari is a PHP library for storing **confidential data** separately from business records and controlling access to individual fields. A `ProtectedRecord` exposes encrypted fields according to the access policy. Your application uses a token to retrieve the protected record. To look up the business record after a search, it can read an authorized identifier from the protected record.

You define the schema and access policy for each kind of data, such as contract terms, internal financial figures or personal information. Azukari encrypts each record and applies your policy when a caller reads it. A field can be disclosed in full, masked or withheld.

## Four responsibilities

| Component | Responsibility |
|---|---|
| [Vault](src/Core/Vault.php) | Issues, resolves, revokes and erases records through tokens. At issuance, it stores any configured search index entries with the record. |
| [VaultSearch](src/Core/VaultSearch.php) | Finds records by an indexed field. It checks search permission, verifies candidates and returns authorized `ProtectedRecord` objects. |
| TypedVault | Binds the request's `AccessContext` and exposes domain operations such as `resolve()` and `findByPostalCode()`. |
| VaultDTO | Exposes `ProtectedRecord` fields under domain names and returns their values and disclosure states through `DisclosureValue`. |

The library provides `Vault` and `VaultSearch` as general-purpose APIs. Your application defines its own TypedVault and VaultDTO.

## Try it with SQLite

From a checkout, use PHP 8.5 or later with mbstring, OpenSSL, PDO, PDO SQLite and Composer. Run the following command in the repository root.

```sh
composer install
```

In this example, a support agent can see the supplier's name and the last four characters of a contract reference. The negotiated price stays hidden. Billing can search by supplier and read the full contract number.

Save the three PHP blocks below in order as `demo.php` in the repository root and run `php demo.php`. The demo uses an in-memory database, temporary keys and three fictional identities. All data disappears when the process exits.

<details>
<summary>1. Set up the database, keys and access policy</summary>

```php
<?php

require __DIR__ . '/vendor/autoload.php';

use Azukari\Core\Authorization\{AccessContext, AccessDecision, AccessRequest, Operation, VaultAuthorizer};
use Azukari\Core\Cryptography\BlindIndexKeyProvider;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Storage\SqliteVaultStore;
use Azukari\Core\Vault;

$pdo = new PDO('sqlite::memory:');
$pdo->exec('PRAGMA foreign_keys = ON');
$pdo->exec(file_get_contents(__DIR__ . '/example/migrations/001_address.sql'));
$pdo->exec(file_get_contents(__DIR__ . '/example/migrations/002_blind_indexes.sql'));
$pdo->exec('ALTER TABLE address_vault RENAME TO contract_vault');

$keys = new class implements BlindIndexKeyProvider {
    private string $token;
    private string $data;
    private string $index;

    public function __construct()
    {
        $this->token = random_bytes(32);
        $this->data = random_bytes(32);
        $this->index = random_bytes(32);
    }

    public function indexKey(): string { return $this->index; }
    public function activeTokenKeyVersion(): string { return 't1'; }
    public function activeDataKeyVersion(): string { return 'd1'; }
    public function tokenKey(string $version): string { return match ($version) { 't1' => $this->token }; }
    public function dataKey(string $version): string { return match ($version) { 'd1' => $this->data }; }
};

$authorizer = new class implements VaultAuthorizer {
    public function authorize(AccessRequest $request): AccessDecision
    {
        return match ([$request->context->subjectId, $request->operation]) {
            ['writer', Operation::Issue] => new AccessDecision(true),
            ['billing', Operation::Search] => new AccessDecision(true, ['supplier' => Disclosure::Full]),
            ['billing', Operation::Resolve] => new AccessDecision(true, ['contract_no' => Disclosure::Full]),
            ['support', Operation::Resolve] => new AccessDecision(true, [
                'supplier' => Disclosure::Full,
                'contract_no' => Disclosure::Masked,
            ]),
            default => new AccessDecision(false),
        };
    }
};

$support = new AccessContext('support');
```

</details>

### 2. Define your schema

Declare at least one field. Field names must be valid UTF-8 strings, must not start with a NUL character, and must remain strings when used as PHP array keys. For example, PHP converts `"0"` to an integer key but keeps `"01"` as a string.

Each field holds a string. Set its flag to `true` to also accept `null`. The schema defines how to mask a field. The policy above determines who receives that mask.

Pass the name of one declared, non-nullable field as `referenceKey`. Both issuance methods require its value. The identifier is encrypted with the other fields. Pass `referenceKey: null` if you have no identifier. All other schema checks still apply.

Schema construction copies nullability, mask and index entries by value, including PHP references. Keep mask closures deterministic. Mutable state captured by a closure remains under application control.

```php
$schema = new Schema(
    'contract',
    ['supplier' => false, 'contract_no' => false, 'price' => true],
    referenceKey: 'contract_no',
    masks: [
        'contract_no' => static fn(string $value): string => '****' . substr($value, -4),
    ],
    blindIndexes: [
        SearchIndex::exact('supplier'),
        SearchIndex::prefix('supplier', lengths: [1, 3]),
        SearchIndex::suffix('supplier', lengths: [4]),
    ],
);

$store = new SqliteVaultStore($pdo, $schema);
$vault = new Vault($store, $schema, $authorizer, $keys);
```

### 3. Issue a token and read the permitted fields

[Vault](src/Core/Vault.php) encrypts the record and returns a token. Resolving the token checks access and returns a [ProtectedRecord](src/Core/Record/ProtectedRecord.php). The first field read decrypts the payload and applies the disclosure rules. Later reads reuse the disclosed values.

```php
$token = $vault->issue(new AccessContext('writer'), [
    'supplier' => 'Example Ltd.',
    'contract_no' => 'CTR-2026-1234',
    'price' => '500000',
]);

$record = $vault->resolve($support, $token);
echo $record->read('supplier')->value, PHP_EOL;          // Example Ltd.
echo $record->reference()?->value, PHP_EOL;             // ****1234
echo $record->read('price')->disclosure->name, PHP_EOL;  // Denied
```

Here `$schema->referenceKey` holds the field name `contract_no`. Calling `reference()` returns the same [DisclosureValue](src/Core/Record/DisclosureValue.php) as `read('contract_no')`, including masked or denied results. Only a schema with `referenceKey: null` makes `reference()` return `null`.

Check `disclosure` and `state` before interpreting a null `value`. A field can be present with a null value, missing from an older record, or unavailable because the policy hides its existence.

## Working with tokens through Vault

| Method | Behavior |
|---|---|
| `issue()` | Stores an immutable encrypted record with any configured index entries and returns its token. |
| `issueWithAnchor()` | Issues a token permanently bound to one active `TokenAnchor`. Failure never creates a standalone token. |
| `resolve()` | Looks up a token, checks access and returns a `ProtectedRecord`. |
| `resolveMany()` | Returns a list of `ProtectedRecord` objects in input order, preserving duplicates. A missing, revoked or denied record fails the entire call. |
| `revoke()` | Prevents future resolution and search without deleting the record. |
| `erase()` | Removes the token, payload and index entries from the active database, including for a revoked record. |

### Revoking access across records with TokenAnchor

A [TokenAnchor](src/Core/TokenAnchor.php) lets you stop access to multiple records at once. Share anchors across schemas only within one administrative domain using the same database, token key and key version. An anchor holds no payload and cannot be nested. Only new tokens can be bound.

Apply migration 003 after 001 and **upgrade every reader, including search and custom stores, before issuing bound tokens**. Older readers ignore anchor revocation. Existing tokens remain standalone. Databases that only use standalone tokens can skip 003.

To issue a bound token, use a [TokenAnchorStore](src/Core/Storage/TokenAnchorStore.php) and a policy implementing both `VaultAuthorizer` and [TokenAnchorAuthorizer](src/Core/Authorization/TokenAnchorAuthorizer.php). The same caller needs `Issue` for the schema and `Add` for the anchor and schema. Anchor permissions grant no record access.

Append this example to the SQLite demo. Here the manager controls every anchor and the writer can attach contracts to any anchor. To restrict access to particular anchors, check `$request->anchorId` for `Add` and `Revoke`.

```php
use Azukari\Core\Authorization\{TokenAnchorAccessRequest, TokenAnchorAuthorizer, TokenAnchorOperation};
use Azukari\Core\TokenAnchorManager;

$pdo->exec(file_get_contents(__DIR__ . '/example/migrations/003_token_anchors.sql'));
$policy = new class($authorizer) implements VaultAuthorizer, TokenAnchorAuthorizer {
    public function __construct(private VaultAuthorizer $records) {}

    public function authorize(AccessRequest $request): AccessDecision
    {
        return $this->records->authorize($request);
    }

    public function authorizeAnchor(TokenAnchorAccessRequest $request): bool
    {
        return match ($request->operation) {
            TokenAnchorOperation::Create, TokenAnchorOperation::Revoke => $request->context->subjectId === 'manager',
            TokenAnchorOperation::Add => $request->context->subjectId === 'writer' && $request->schema === 'contract',
        };
    }
};

$anchors = new TokenAnchorManager($store, $policy, $keys);
$vault = new Vault($store, $schema, $policy, $keys);
$manager = new AccessContext('manager');
$anchor = $anchors->create($manager);
$token = $vault->issueWithAnchor(new AccessContext('writer'), $anchor, [
    'supplier' => 'Example Ltd.', 'contract_no' => 'CTR-2026-5678', 'price' => null,
]);
$anchors->revoke($manager, $anchor);
```

Revocation is permanent. Each retry checks permission and keeps the first revocation time. Mark revocation complete only when `revoke()` succeeds. If a transient write conflict occurs, for example with another SQLite writer, retry with the same anchor.

If an anchor is revoked or missing, new issuance under it and resolution of its tokens fail. A single affected token fails the entire `resolveMany()` call. Searches omit those records. Previously returned `ProtectedRecord` objects keep their permissions.

Revocation leaves ciphertext, indexes and individual token states intact. Keep the tokens for individually authorized `Vault::revoke()` or `Vault::erase()` calls, which remain available after anchor revocation. There is no automatic bulk erasure or key destruction.

## Finding records through VaultSearch

Use [SearchIndex](src/Core/Record/SearchIndex.php) to configure one or more search modes per field. Apply migration 002 and use the same [Schema](src/Core/Record/Schema.php), store configuration, keys and payload format for issuance and search. Supply a separate, stable 32-byte key through [BlindIndexKeyProvider](src/Core/Cryptography/BlindIndexKeyProvider.php). A `referenceKey` grants no search permission and creates no automatic index.

| Demo index | Example search | Indexed part used to find candidates |
| --- | --- | --- |
| `exact('supplier')` | `searchExact($billing, 'supplier', 'Example Ltd.')` | The full value `Example Ltd.` |
| `prefix('supplier', lengths: [1, 3])` | `searchPrefix($billing, 'supplier', 'Exam')` | First three characters `Exa` |
| `suffix('supplier', lengths: [4])` | `searchSuffix($billing, 'supplier', 'e Ltd.')` | Last four characters `Ltd.` |

Define each field and mode combination once. For each prefix or suffix index, specify one or more distinct positive lengths in Unicode code points. For example, `👍🏻` counts as two. UTF-8 input is matched without normalization, width conversion or case folding. Issuance indexes every configured length that fits the value. Search uses the longest one that fits the query. An unknown field, an unconfigured mode or an empty or too-short prefix or suffix raises `VaultException` when iteration starts. There is no full scan fallback.

### Look up business records in batches of 500

All three methods return a `Generator` that yields one `ProtectedRecord` at a time. Validation, authorization and database reads begin on iteration. Append this block to the SQLite demo to search by supplier prefix and look up fully disclosed, non-null contract numbers in batches of up to 500. The business database checks ownership separately. Vault returns each match even if its reference is absent or shared by other records.

```php
$business = new PDO('sqlite::memory:');
$business->exec('CREATE TABLE contracts (number TEXT PRIMARY KEY, owner TEXT, status TEXT)');
$business->exec("INSERT INTO contracts VALUES ('CTR-2026-1234', 'billing', 'Active')");

$billing = new AccessContext('billing');
$search = new \Azukari\Core\VaultSearch($store, $schema, $authorizer, $keys);
$showStatuses = static function (array $numbers) use ($business, $billing): void {
    $slots = implode(', ', array_fill(0, count($numbers), '?'));
    $find = $business->prepare("SELECT status FROM contracts WHERE owner = ? AND number IN ($slots)");
    $find->execute([$billing->subjectId, ...$numbers]);
    while (($status = $find->fetchColumn()) !== false) {
        echo $status, PHP_EOL;  // Active
    }
};

$numbers = [];
foreach ($search->searchPrefix($billing, 'supplier', 'Exam') as $record) {
    $reference = $record->reference();
    if ($reference?->disclosure === Disclosure::Full && $reference->value !== null) {
        $numbers[] = $reference->value;
        if (count($numbers) === 500) {
            $showStatuses($numbers);
            $numbers = [];
        }
    }
}
if ($numbers !== []) {
    $showStatuses($numbers);
}
```

### Authorization, revocation and errors during iteration

- Iteration starts by checking that the [authorizer](src/Core/Authorization/VaultAuthorizer.php) grants `Operation::Search` with `Disclosure::Full` on the field at schema level (null record ID). Each candidate needs the same grant and a separate `Operation::Resolve` decision for access and field disclosure. A row-level denial skips that candidate. Vault decrypts authorized candidates, checks the **entire query**, and applies disclosure only to matches. `read()` and `reference()` reuse the disclosed values.
- PDO stores fetch encrypted candidates in batches ordered by internal ID. Choose your own processing batch size or `break` to avoid decrypting further candidates. Each fetch reflects committed token and anchor revocations and erasures at that time. There is no single snapshot across a search. Already fetched candidates can still be returned after revocation. Keep unrelated transactions and SQL cursors off the dedicated connection.
- No matches means zero results. Schema-level denial, database errors, policy failures, decryption errors and integrity failures stop iteration with `VaultException`. Earlier records retain their original disclosure. Catch exceptions around the entire `foreach` and decide how to roll back or retry any business operations already performed.

Identical indexed strings on the same field and mode produce equal tags, revealing their frequency to the database. Choose short prefixes and suffixes carefully. Only newly issued records receive tags. Adding indexes or changing lengths or the index key requires a separate rebuild for existing records. There is no automatic backfill.

## Using TypedVault and VaultDTO in your domain

The address example uses [AddressVault](example/AddressVault.php) as its TypedVault. It takes the request's `AccessContext` at creation. When the caller invokes `resolve($token)`, it passes the bound context to `Vault::resolve()` and wraps the resulting `ProtectedRecord` in an [Address](example/Address.php) VaultDTO. The `Address` property `postalCode` reads `postal_code` from the record and returns its `DisclosureValue`.

To add postal code search, define `findByPostalCode()` on your TypedVault. Pass its bound context and the postal code to `VaultSearch::searchExact()`, then wrap each returned `ProtectedRecord` in an `Address`.

You can use a VaultDTO as part of a domain model or map its disclosed fields to your own value object. TypedVault and VaultDTO require no common base class.

Keep resolved records and their wrappers within the current request or job. A property read can throw `VaultException` if decryption fails.

## Migrating to ProtectedRecord and SearchIndex

**Breaking changes** affect index definitions and search results. Pass a list of `SearchIndex` objects to `blindIndexes`. Existing exact tags remain valid. `searchExact()` now returns a `Generator`. Use `iterator_to_array()` if you need all results in memory. `resolveMany()` still returns an array.

If upgrading from `Record`, use `ProtectedRecord` for records returned by `resolve()`, `resolveMany()` and `searchExact()`. Add `referenceKey` as the required third `Schema` argument, before `masks` and `blindIndexes`.

```diff
-use Azukari\Core\Record\Record;
+use Azukari\Core\Record\ProtectedRecord;
+use Azukari\Core\Record\SearchIndex;

-$schema = new Schema('member', ['phone' => false], blindIndexes: ['phone']);
+$schema = new Schema('member', ['phone' => false], referenceKey: null, blindIndexes: [SearchIndex::exact('phone')]);
```

If existing payloads have no identifier, use `referenceKey: null` as in [AddressVault](example/AddressVault.php). If they already contain a required field such as `member_id`, set `referenceKey: 'member_id'`. Older payloads missing a newly designated field yield `ValueState::Missing` when fully disclosed. No database or payload format change is required. The Vault still stores only a token HMAC.

## Storage and configuration

The PDO stores use a payload table named `<schema>_vault` for each schema. Migration 001 creates the shared tables and one sample payload table. The demo renames that table to `contract_vault`. For additional schemas, create only their payload tables.

| Backend | Sample migration | Optional blind indexes | Optional anchors |
|---|---|---|---|
| SQLite | [001_address.sql](example/migrations/001_address.sql) | [002_blind_indexes.sql](example/migrations/002_blind_indexes.sql) | [003_token_anchors.sql](example/migrations/003_token_anchors.sql) |
| MySQL (`pdo_mysql`) | [001_address.sql](example/migrations/mysql/001_address.sql) | [002_blind_indexes.sql](example/migrations/mysql/002_blind_indexes.sql) | [003_token_anchors.sql](example/migrations/mysql/003_token_anchors.sql) |

- Use a dedicated PDO connection in exception mode. Keep `PDO::ATTR_STRINGIFY_FETCHES` off, use `PDO::NULL_NATURAL` for `PDO::ATTR_ORACLE_NULLS`, and keep column names natural or lowercase. Azukari checks these settings at store construction and on entry to vault operations. Azukari manages its own transactions.
- For MySQL, enable strict SQL mode. Azukari also checks that autocommit is on and `PDO::ATTR_FETCH_TABLE_NAMES` is off so that result columns have no table prefix.
- Build `AccessContext` from trusted authentication. Your application supplies the authorization policy, schema and keys. TypedVault delegates authorization to `Vault` and `VaultSearch`.
- The default [payload cipher](src/Core/Cryptography/OpenSslPayloadCipher.php) uses AES-256-GCM. Keep distinct, persistent 32-byte token and data keys outside the vault database. The demo generates fresh keys on every run. See the [key provider contract](src/Core/Cryptography/VaultKeyProvider.php) for versioning and database restore requirements.

## Development

```sh
vendor/bin/pest
vendor/bin/pest --testsuite=Unit
vendor/bin/pest --testsuite=Integration
vendor/bin/phpstan analyse
vendor/bin/mago fmt --check src example tests
vendor/bin/mago lint src example tests
```

The Unit suite runs without a database. Integration runs the [shared tests](tests/Integration/Shared/) against SQLite and, when configured, MySQL. It also runs backend-specific tests and the SQLite AddressVault example.

Both the shared MySQL cases and the [MySQL-specific tests](tests/Integration/Mysql/) run when `VAULT_MYSQL_TEST_DSN` is set. Use an empty test database and supply `VAULT_MYSQL_TEST_USER` and `VAULT_MYSQL_TEST_PASSWORD`. The tests create and drop tables.
