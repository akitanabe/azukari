<?php

declare(strict_types=1);

use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;

beforeEach()->with('databases');

it('rejects incompatible PDO connection settings before accepting records', function (
    string $_database,
    int $attribute,
    int|bool $value,
): void {
    $connection = $this->database->connect();
    $connection->setAttribute($attribute, $value);
    expect(fn() => address_vault($connection))->toThrow(VaultException::class);
})->with([
    'warning errors' => [PDO::ATTR_ERRMODE, PDO::ERRMODE_WARNING],
    'numeric strings' => [PDO::ATTR_STRINGIFY_FETCHES, true],
    'uppercase columns' => [PDO::ATTR_CASE, PDO::CASE_UPPER],
    'null to string' => [PDO::ATTR_ORACLE_NULLS, PDO::NULL_TO_STRING],
    'empty string to null' => [PDO::ATTR_ORACLE_NULLS, PDO::NULL_EMPTY_STRING],
])->group('Azukari.Storage.ConnectionValidity');

it('round trips records with natural or lowercase column names', function (string $_database, int $case): void {
    $this->pdo->setAttribute(PDO::ATTR_CASE, $case);
    $vault = address_vault($this->pdo);
    $token = $vault->issue($this->admin, sample_address());
    expect($vault->resolve($this->admin, $token)->read('city')->value)->toBe('千代田区');
})->with([PDO::CASE_NATURAL, PDO::CASE_LOWER])->group(
    'Azukari.Storage.ConnectionValidity',
    'Azukari.Storage.RowDecoding',
);

it('rejects changed fetch settings before reserving an attempt or writing a record', function (): void {
    $this->pdo->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, true);
    expect(fn() => $this->vault->issue($this->admin, sample_address()))->toThrow(VaultException::class);
    $this->pdo->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, false);
    foreach (['vault_encryption_usage', 'vault_tokens', 'address_vault'] as $table) {
        expect($this->pdo->query("SELECT COUNT(*) FROM {$table}")->fetchColumn())->toBe(0);
    }
})->group('Azukari.Storage.ConnectionValidity');

it('rechecks the connection before any operation can call the policy or change state', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $schema = indexed_schema();
    $writer = indexed_vault($this->pdo);
    $values = ['city' => '東京', 'building' => null];
    $token = $writer->issue($this->admin, $values);
    $policy = $this->createMock(VaultAuthorizer::class);
    $policy->expects($this->never())->method('authorize');
    $vault = new Vault(vault_store($this->pdo, $schema), $schema, $policy, address_keys());
    $search = indexed_vault_search($this->pdo, $policy);

    $this->pdo->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, true);
    foreach ([
        fn() => $vault->issue($this->admin, $values),
        fn() => $vault->resolve($this->admin, $token),
        fn() => $vault->resolveMany($this->admin, []),
        fn() => $vault->resolveMany($this->admin, [$token]),
        fn() => $vault->revoke($this->admin, $token),
        fn() => $vault->erase($this->admin, $token),
        fn() => $search->searchExact($this->admin, 'city', '東京')->rewind(),
    ] as $call) {
        expect($call)->toThrow(VaultException::class);
    }
    $this->pdo->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, false);
    expect($this->pdo->inTransaction())
        ->toBeFalse()
        ->and($this->pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(1)
        ->and($writer->resolve($this->admin, $token)->read('city')->value)
        ->toBe('東京')
        ->and(iterator_count(indexed_vault_search($this->pdo)->searchExact($this->admin, 'city', '東京')))
        ->toBe(1);
})->group('Azukari.Storage.ConnectionBoundary', 'Azukari.Storage.ConnectionValidity');
