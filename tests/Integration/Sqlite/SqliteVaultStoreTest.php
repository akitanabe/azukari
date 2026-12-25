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
});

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
});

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
});

it('removes tags even when erasing through an unindexed SQLite connection', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $token = indexed_vault($this->pdo)->issue($this->admin, ['city' => '東京', 'building' => null]);
    $connection = $this->database->connect();
    $connection->exec('PRAGMA foreign_keys = OFF');
    address_vault($connection)->erase($this->admin, $token);
    expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())->toBe(0);
});
