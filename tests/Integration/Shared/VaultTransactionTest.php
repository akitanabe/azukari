<?php

declare(strict_types=1);

use Azukari\Core\VaultException;

beforeEach()->with('databases');

it('leaves the caller transaction and its pending writes intact', function (
    string $_database,
    string $operation,
): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $call = match ($operation) {
        'issue' => fn() => $this->vault->issue($this->admin, sample_address()),
        'resolve' => fn() => $this->vault->resolve($this->admin, $token),
        'resolveMany' => fn() => $this->vault->resolveMany($this->admin, [$token]),
        'empty batch' => fn() => $this->vault->resolveMany($this->admin, []),
        'revoke' => fn() => $this->vault->revoke($this->admin, $token),
        'erase' => fn() => $this->vault->erase($this->admin, $token),
    };

    $usage = 'SELECT attempts FROM vault_encryption_usage';
    $rows = fn(): array => [
        $this->pdo->query('SELECT * FROM vault_tokens')->fetchAll(PDO::FETCH_ASSOC),
        $this->pdo->query('SELECT * FROM address_vault')->fetchAll(PDO::FETCH_ASSOC),
    ];
    $before = $rows();
    $this->pdo->beginTransaction();
    try {
        $this->pdo->exec('UPDATE vault_encryption_usage SET attempts = 7');
        expect($call)
            ->toThrow(VaultException::class)
            ->and($this->pdo->inTransaction())
            ->toBeTrue()
            ->and((int) $this->pdo->query($usage)->fetchColumn())
            ->toBe(7)
            ->and($rows())
            ->toBe($before);
    } finally {
        if ($this->pdo->inTransaction()) {
            $this->pdo->rollBack();
        }
    }

    $other = $this->database->connect();
    expect((int) $other->query($usage)->fetchColumn())
        ->toBe(1)
        ->and(address_vault($other)->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区');
    expect($this->vault->resolveMany($this->admin, []))->toBe([]);
})->with(['issue', 'resolve', 'resolveMany', 'empty batch', 'revoke', 'erase'])->group(
    'Azukari.Storage.TransactionBoundary',
    'Azukari.Storage.GuardedOperations',
);

it('rolls back an indexed issue without the index migration and permits a retry after migration', function (): void {
    $writer = indexed_vault($this->pdo);
    $data = ['city' => '東京', 'building' => null];
    $other = $this->database->connect();

    expect(fn() => $writer->issue($this->admin, $data))
        ->toThrow(VaultException::class)
        ->and($this->pdo->inTransaction())
        ->toBeFalse()
        ->and((int) $other->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and((int) $other->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(0)
        ->and((int) $other->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(1);

    $this->database->migrateIndexes($this->pdo);
    $writer->issue($this->admin, $data);

    expect(iterator_count(indexed_vault_search($other)->searchExact($this->admin, 'city', '東京')))
        ->toBe(1)
        ->and((int) $other->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(2);
})->group('Azukari.Vault.Issue', 'Azukari.Storage.StorageConsistency', 'Azukari.Storage.EncryptionUsage');
