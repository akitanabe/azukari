<?php

declare(strict_types=1);

use Azukari\Core\VaultException;

it('preserves lookup and search columns with SQLite column name pragmas', function (int $full, int $short): void {
    $this->database->migrateIndexes($this->pdo);
    $vault = indexed_vault($this->pdo);
    $search = indexed_vault_search($this->pdo);
    $token = $vault->issue($this->admin, ['city' => '東京', 'building' => null]);
    $this->pdo->exec("PRAGMA full_column_names = {$full}");
    $this->pdo->exec("PRAGMA short_column_names = {$short}");

    expect($vault->resolve($this->admin, $token)->read('city')->value)
        ->toBe('東京')
        ->and($vault->resolveMany($this->admin, [$token])[0]->read('city')->value)
        ->toBe('東京')
        ->and($search->searchExact($this->admin, 'city', '東京')->current()->read('city')->value)
        ->toBe('東京');
    $vault->revoke($this->admin, $token);
    expect(iterator_to_array($search->searchExact($this->admin, 'city', '東京')))->toBe([]);
})->with([[0, 0], [1, 0], [1, 1]])->group('Azukari.Storage.SqliteSettings');

it('reserves exactly one attempt per issue when SQLite reports change counts as rows', function (): void {
    $this->pdo->exec('PRAGMA count_changes = ON');
    $observer = $this->database->connect();
    $usage = static fn(): int => $observer
        ->query("SELECT attempts FROM vault_encryption_usage WHERE key_version = 'data-1'")
        ->fetchColumn();
    $this->vault->issue($this->admin, sample_address());
    expect($usage())->toBe(1);

    $observer->exec("UPDATE vault_encryption_usage SET attempts = 16777215 WHERE key_version = 'data-1'");
    $this->vault->issue($this->admin, sample_address());
    expect($usage())
        ->toBe(16_777_216)
        ->and(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and($usage())
        ->toBe(16_777_216)
        ->and($observer->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(2);
})->group('Azukari.Storage.SqliteSettings', 'Azukari.Storage.EncryptionUsage');
