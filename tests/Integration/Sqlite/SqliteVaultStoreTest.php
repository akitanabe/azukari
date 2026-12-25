<?php

declare(strict_types=1);

use Azukari\Core\VaultException;

it('rejects a read that would reuse a caller transaction snapshot from before revocation', function (): void {
    $this->pdo->exec('PRAGMA journal_mode = WAL');
    $token = $this->vault->issue($this->admin, sample_address());
    $reader = $this->database->connect();
    $otherVault = address_vault($reader);
    $reader->beginTransaction();
    $reader->query('SELECT id FROM vault_tokens')->fetchColumn();

    $this->vault->revoke($this->admin, $token);

    expect(fn() => $otherVault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($reader->inTransaction())
        ->toBeTrue();

    $reader->rollBack();
})->group('Azukari.Storage.TransactionBoundary');

it('rolls back both issuance and erasure when a storage write fails', function (): void {
    $this->pdo->exec(
        "CREATE TRIGGER reject_payload BEFORE INSERT ON address_vault BEGIN SELECT RAISE(ABORT, 'test'); END",
    );

    expect(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0);

    $this->pdo->exec('DROP TRIGGER reject_payload');
    $token = $this->vault->issue($this->admin, sample_address());
    $this->pdo->exec(
        "CREATE TRIGGER reject_erase BEFORE DELETE ON vault_tokens BEGIN SELECT RAISE(ABORT, 'test'); END",
    );

    expect(fn() => $this->vault->erase($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区');
})->group('Azukari.Storage.StorageConsistency');

it('resolves a SQLite batch across multiple lookups', function (): void {
    $pdo = new PDO('sqlite::memory:');
    $pdo->exec('PRAGMA foreign_keys = ON');
    $this->database->migrate($pdo);
    $vault = address_vault($pdo);
    $tokens = [];
    for ($position = 0; $position < 501; ++$position) {
        $tokens[] = $vault->issue($this->admin, array_replace(sample_address(), ['street' => "street {$position}"]));
    }

    $records = $vault->resolveMany($this->admin, $tokens);

    expect($records)
        ->toHaveCount(501)
        ->and($records[499]->read('street')->value)
        ->toBe('street 499')
        ->and($records[500]->read('street')->value)
        ->toBe('street 500');
});

it('rolls back the entire issue if index insertion fails', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $this->pdo->exec(
        "CREATE TRIGGER reject_tag BEFORE INSERT ON vault_blind_indexes BEGIN SELECT RAISE(ABORT, 'test'); END",
    );
    expect(fn() => indexed_vault($this->pdo)->issue($this->admin, [
        'city' => '東京',
        'building' => null,
    ]))->toThrow(VaultException::class);
    foreach (['vault_tokens', 'address_vault', 'vault_blind_indexes'] as $table) {
        expect((int) $this->pdo->query("SELECT COUNT(*) FROM {$table}")->fetchColumn())->toBe(0);
    }
    expect(indexed_vault_search($this->pdo)->searchExact($this->admin, 'city', '東京'))->toBe([]);
})->group('Azukari.Search.SearchLifecycle');

it('removes tags even when erasing through an unindexed SQLite connection', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $token = indexed_vault($this->pdo)->issue($this->admin, ['city' => '東京', 'building' => null]);
    $connection = $this->database->connect();
    $connection->exec('PRAGMA foreign_keys = OFF');
    address_vault($connection)->erase($this->admin, $token);
    expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
        ->toBe(0)
        ->and(indexed_vault_search($this->pdo)->searchExact($this->admin, 'city', '東京'))
        ->toBe([]);
})->group('Azukari.Search.SearchLifecycle');

it('rejects an invalid column type even when every other stored value is valid', function (string $column): void {
    // Untyped SQLite columns simulate a schema that does not enforce the expected storage types.
    $pdo = new PDO('sqlite::memory:');
    $pdo->exec('CREATE TABLE vault_tokens (id, revoked_at, token_hash, token_key_version, schema_name)');
    $pdo->exec('CREATE TABLE address_vault (vault_id, payload, key_version, format_version)');
    $pdo->exec("INSERT INTO vault_tokens VALUES ('a', NULL, 'hash', 'token-1', 'address')");
    $pdo->exec("INSERT INTO address_vault VALUES ('a', 'encrypted', 'data-1', 1)");
    $store = vault_store($pdo, indexed_schema());
    expect($store->findRecord('hash', 'token-1')['id'])->toBe('a');

    $pdo->exec(match ($column) {
        'id' => 'UPDATE vault_tokens SET id = 42; UPDATE address_vault SET vault_id = 42',
        'revoked_at' => 'UPDATE vault_tokens SET revoked_at = 42',
        'payload' => 'UPDATE address_vault SET payload = 42',
        'key_version' => 'UPDATE address_vault SET key_version = 42',
        'format_version' => "UPDATE address_vault SET format_version = '1'",
    });

    expect(fn() => $store->findRecord('hash', 'token-1'))->toThrow(VaultException::class);
})->with(['id', 'revoked_at', 'payload', 'key_version', 'format_version']);

it('keeps indexed writes atomic while retaining charges for failed attempts', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $vault = indexed_vault($this->pdo);
    $values = ['city' => '東京', 'building' => '本館'];
    $this->pdo->exec("CREATE TRIGGER reject_second_tag BEFORE INSERT ON vault_blind_indexes
         WHEN EXISTS (SELECT 1 FROM vault_blind_indexes WHERE vault_id = NEW.vault_id)
         BEGIN SELECT RAISE(ABORT, 'test'); END");
    expect(fn() => $vault->issue($this->admin, $values))->toThrow(VaultException::class);
    $observer = $this->database->connect();
    $snapshot = static fn(): array => $observer
        ->query("SELECT (SELECT COUNT(*) FROM vault_tokens), (SELECT COUNT(*) FROM address_vault),
                (SELECT COUNT(*) FROM vault_blind_indexes),
                (SELECT attempts FROM vault_encryption_usage WHERE key_version = 'data-1')")
        ->fetch(PDO::FETCH_NUM);
    expect($snapshot())->toBe([0, 0, 0, 1]);

    $this->pdo->exec('DROP TRIGGER reject_second_tag');
    $token = $vault->issue($this->admin, $values);
    expect($snapshot())->toBe([1, 1, 2, 2]);
    $this->pdo->exec(
        "CREATE TRIGGER reject_token_delete AFTER DELETE ON vault_tokens BEGIN SELECT RAISE(ABORT, 'test'); END",
    );
    expect(fn() => $vault->erase($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($snapshot())
        ->toBe([1, 1, 2, 2])
        ->and(indexed_vault_search($observer)->searchExact($this->admin, 'building', '本館'))
        ->toHaveCount(1);

    $this->pdo->exec('DROP TRIGGER reject_token_delete');
    $vault->erase($this->admin, $token);
    expect($snapshot())->toBe([0, 0, 0, 2]);
})->group('Azukari.Storage.StorageConsistency', 'Azukari.Storage.EncryptionUsage');
