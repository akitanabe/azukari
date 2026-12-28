<?php

declare(strict_types=1);

use Azukari\Core\Record\Schema;
use Azukari\Core\Storage\SqliteVaultStore;
use Azukari\Core\VaultException;

it('rolls back issuance and retains the encryption attempt when the payload write fails', function (): void {
    $this->pdo->exec('ALTER TABLE address_vault ADD CONSTRAINT reject_payload CHECK (format_version = 2)');

    expect(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and((int) $this->pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(1);

    $this->pdo->exec('ALTER TABLE address_vault DROP CHECK reject_payload');
    $token = $this->vault->issue($this->admin, sample_address());
    expect($this->vault->resolve($this->admin, $token)->read('city')->value)->toBe('千代田区');
})->group('Azukari.Storage.StorageConsistency', 'Azukari.Storage.EncryptionUsage');

it('enforces the encryption attempt limit with MySQL found rows enabled', function (): void {
    $otherConnection = $this->database->connect([Pdo\Mysql::ATTR_FOUND_ROWS => true]);
    $otherVault = address_vault($otherConnection);
    $this->pdo->exec("INSERT INTO vault_encryption_usage (key_version, attempts) VALUES ('data-1', 16777215)");

    $this->vault->issue($this->admin, sample_address());

    expect(fn() => $otherVault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(16_777_216);
})->group('Azukari.Storage.EncryptionUsage');

it('rejects a connection with autocommit disabled', function (): void {
    $connection = $this->database->connect([PDO::ATTR_AUTOCOMMIT => false]);

    expect(fn() => address_vault($connection))->toThrow(VaultException::class);
})->group('Azukari.Storage.ConnectionValidity');

it('rechecks MySQL autocommit before issuing a record', function (): void {
    $connection = $this->database->connect();
    $vault = address_vault($connection);
    $connection->setAttribute(PDO::ATTR_AUTOCOMMIT, false);
    expect(fn() => $vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_encryption_usage')->fetchColumn())
        ->toBe(0);
})->group('Azukari.Storage.ConnectionValidity');

it('rejects table-qualified column names when constructing a MySQL store', function (): void {
    $connection = $this->database->connect([PDO::ATTR_FETCH_TABLE_NAMES => true]);

    expect(fn() => address_vault($connection))->toThrow(VaultException::class);
})->group('Azukari.Storage.ConnectionValidity');

it('rejects table-qualified column names before reserving an attempt or writing a record', function (): void {
    $connection = $this->database->connect();
    $vault = address_vault($connection);
    $connection->setAttribute(PDO::ATTR_FETCH_TABLE_NAMES, true);

    expect(fn() => $vault->issue($this->admin, sample_address()))->toThrow(VaultException::class);
    foreach (['vault_encryption_usage', 'vault_tokens', 'address_vault'] as $table) {
        expect($this->pdo->query("SELECT COUNT(*) FROM {$table}")->fetchColumn())->toBe(0);
    }
})->group('Azukari.Storage.ConnectionValidity', 'Azukari.Storage.ConnectionBoundary');

it('rechecks table-qualified column names even for empty batches and searches without matches', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $search = indexed_vault_search($this->pdo);
    $this->pdo->setAttribute(PDO::ATTR_FETCH_TABLE_NAMES, true);

    expect(fn() => $this->vault->resolveMany($this->admin, []))
        ->toThrow(VaultException::class)
        ->and(fn() => $search->searchExact($this->admin, 'city', '東京')->rewind())
        ->toThrow(VaultException::class);

    $this->pdo->setAttribute(PDO::ATTR_FETCH_TABLE_NAMES, false);
    expect($this->vault->resolveMany($this->admin, []))
        ->toBe([])
        ->and(iterator_to_array($search->searchExact($this->admin, 'city', '東京')))
        ->toBe([]);
})->group('Azukari.Storage.ConnectionValidity', 'Azukari.Storage.ConnectionBoundary');

it('reserves space for the payload table suffix in MySQL identifiers', function (): void {
    $name = str_repeat('a', times: 58);
    $schema = new Schema($name, ['city' => false], referenceKey: null);
    $tooLong = new Schema($name . 'a', ['city' => false], referenceKey: null);

    expect(vault_store($this->pdo, $schema)->schemaName())
        ->toBe($name)
        ->and(fn() => vault_store($this->pdo, $tooLong))
        ->toThrow(VaultException::class)
        ->and(fn() => new SqliteVaultStore($this->pdo, $schema))
        ->toThrow(VaultException::class);
})->group('Azukari.Storage.ConnectionValidity');
