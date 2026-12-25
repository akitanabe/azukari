<?php

declare(strict_types=1);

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
})->with([PDO::CASE_NATURAL, PDO::CASE_LOWER])->group('Azukari.Storage.ConnectionValidity');

it('rejects changed fetch settings before reserving an attempt or writing a record', function (): void {
    $this->pdo->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, true);
    expect(fn() => $this->vault->issue($this->admin, sample_address()))->toThrow(VaultException::class);
    $this->pdo->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, false);
    foreach (['vault_encryption_usage', 'vault_tokens', 'address_vault'] as $table) {
        expect($this->pdo->query("SELECT COUNT(*) FROM {$table}")->fetchColumn())->toBe(0);
    }
})->group('Azukari.Storage.ConnectionValidity');
