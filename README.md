# Azukari

English · [日本語](README.ja.md)

Azukari is a PHP library for storing **confidential data** separately from business records and controlling access to individual fields. Your application keeps a token and uses it to request the data a caller is allowed to see.

You define the schema and access policy for each kind of data, such as contract terms, internal financial figures or personal information. Azukari encrypts each record and applies your policy when a caller reads it. A field can be disclosed in full, masked or withheld.

Use the **Raw API** directly or build a **Typed Vault** around it to fit your application's domain model.

## Try it with SQLite

From a checkout, use PHP 8.5 or later with OpenSSL, PDO, PDO SQLite and Composer. Run the following command in the repository root.

```sh
composer install
```

In this example, a support agent can see the supplier's name and the last four characters of a contract reference. The negotiated price stays hidden. The application defines these fields and permissions.

Save the three PHP blocks below in order as `demo.php` in the repository root and run `php demo.php`. The demo uses an in-memory database, temporary keys and two fictional identities. All data disappears when the process exits.

<details>
<summary>1. Set up the database, keys and access policy</summary>

```php
<?php

require __DIR__ . '/vendor/autoload.php';

use Azukari\Core\Authorization\{AccessContext, AccessDecision, AccessRequest, Operation, VaultAuthorizer};
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Storage\SqliteVaultStore;
use Azukari\Core\Vault;

$pdo = new PDO('sqlite::memory:');
$pdo->exec('PRAGMA foreign_keys = ON');
$pdo->exec(file_get_contents(__DIR__ . '/example/migrations/001_address.sql'));
$pdo->exec('ALTER TABLE address_vault RENAME TO contract_vault');

$keys = new class implements VaultKeyProvider {
    private string $token;
    private string $data;

    public function __construct()
    {
        $this->token = random_bytes(32);
        $this->data = random_bytes(32);
    }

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
            ['support', Operation::Resolve] => new AccessDecision(true, [
                'supplier' => Disclosure::Full,
                'reference' => Disclosure::Masked,
            ]),
            default => new AccessDecision(false),
        };
    }
};

$support = new AccessContext('support');
```

</details>

### 2. Define your schema

Each field holds a string. Set its flag to `true` to also accept `null`. The schema defines how to mask a field. The policy above determines who receives that mask.

```php
$schema = new Schema(
    'contract',
    ['supplier' => false, 'reference' => false, 'price' => true],
    masks: [
        'reference' => static fn(string $value): string => '****' . substr($value, -4),
    ],
);

$store = new SqliteVaultStore($pdo, $schema);
$vault = new Vault($store, $schema, $authorizer, $keys);
```

### 3. Issue a token and read the permitted fields

[Vault](src/Core/Vault.php) encrypts the record and returns a token. Resolving the token checks access and returns a [Record](src/Core/Record/Record.php). The first field read decrypts the payload and applies the disclosure rules. Later reads reuse the disclosed values.

```php
$token = $vault->issue(new AccessContext('writer'), [
    'supplier' => 'Example Ltd.',
    'reference' => 'CTR-2026-1234',
    'price' => '500000',
]);

$record = $vault->resolve($support, $token);
echo $record->read('supplier')->value, PHP_EOL;          // Example Ltd.
echo $record->read('reference')->value, PHP_EOL;         // ****1234
echo $record->read('price')->disclosure->name, PHP_EOL;  // Denied
```

Each field returns a [DisclosureValue](src/Core/Record/DisclosureValue.php). Check `disclosure` and `state` before interpreting a null `value`. A field can be present with a null value, missing from an older record, or unavailable because the policy hides its existence.

## Adapting Azukari to your domain

A **Typed Vault** binds the authenticated context and exposes operations in your application's vocabulary. A **Vault DTO** exposes named properties and delegates field reads to `Record`. The Raw API enforces the same access policy whether you use a wrapper or call it directly.

For a separate example, see [AddressVault](example/AddressVault.php) and [Address](example/Address.php). You can use a Vault DTO as part of a domain model or map disclosed fields to your own value object. No base class is required.

Keep resolved records and their wrappers within the current request or job. A property read can throw `VaultException` if decryption fails.

## Choosing an operation

| Method | Behavior |
|---|---|
| `issue()` | Stores an immutable encrypted record and returns its token. |
| `resolve()` | Looks up a known token and checks access before returning a record. |
| `resolveMany()` | Preserves input order and duplicates. A missing, revoked or denied record fails the entire call. |
| `VaultSearch::searchExact()` | Finds authorized records by an indexed field without requiring their tokens. |
| `revoke()` | Prevents future resolution and search without deleting the record. |
| `erase()` | Removes the token, payload and index entries from the active database, including for a revoked record. |

### Exact search with blind indexes

Search is opt-in. To enable it, apply migration 002, add `blindIndexes: ['reference']` to the [Schema](src/Core/Record/Schema.php) constructor on every writer, and supply a [BlindIndexKeyProvider](src/Core/Cryptography/BlindIndexKeyProvider.php) with a separate, stable 32-byte key.

Use the same indexed schema, store configuration, keys and payload format as the issuing `Vault`. `Vault::issue()` stores the index entries with the record.

```php
$search = new \Azukari\Core\VaultSearch($store, $schema, $authorizer, $keys);
$records = $search->searchExact($context, 'reference', 'CTR-2026-1234');
```

The demo grants no search permission. The [authorizer](src/Core/Authorization/VaultAuthorizer.php) must grant `Operation::Search` with `Disclosure::Full` on the requested field, first for the schema (null record ID) and then for each candidate. `Operation::Resolve` separately controls what the caller can read. Azukari decrypts authorized candidates and verifies the exact value before returning matches.

Equal values in the same indexed field produce equal tags, revealing their frequency to the database. Choose fields accordingly. Only newly issued records receive tags. Adding an index or changing the index key requires rebuilding tags for existing data. Azukari does not backfill them automatically.

## Storage and configuration

The PDO stores use a payload table named `<schema>_vault` for each schema. Migration 001 creates the shared tables and one sample payload table. The demo renames that table to `contract_vault`. For additional schemas, create only their payload tables.

| Backend | Sample migration | Optional blind indexes |
|---|---|---|
| SQLite | [001_address.sql](example/migrations/001_address.sql) | [002_blind_indexes.sql](example/migrations/002_blind_indexes.sql) |
| MySQL (`pdo_mysql`) | [001_address.sql](example/migrations/mysql/001_address.sql) | [002_blind_indexes.sql](example/migrations/mysql/002_blind_indexes.sql) |

- Use a dedicated PDO connection in exception mode. Azukari manages its own transactions. MySQL requires autocommit and strict SQL mode.
- Build `AccessContext` from trusted authentication. Your application supplies the authorization policy, schema and keys. Both APIs enforce the same disclosure decisions.
- The default [payload cipher](src/Core/Cryptography/OpenSslPayloadCipher.php) uses AES-256-GCM. Keep distinct, persistent 32-byte token and data keys outside the vault database. The demo generates fresh keys on every run. See the [key provider contract](src/Core/Cryptography/VaultKeyProvider.php) for versioning and database restore requirements.

## Development

```sh
vendor/bin/pest
vendor/bin/phpstan analyse
vendor/bin/mago fmt --check src example tests
vendor/bin/mago lint src example tests
```

The [MySQL integration tests](tests/MysqlVaultStoreTest.php) run when `VAULT_MYSQL_TEST_DSN` is set. Use an empty test database and supply `VAULT_MYSQL_TEST_USER` and `VAULT_MYSQL_TEST_PASSWORD`. The tests create and drop tables.
