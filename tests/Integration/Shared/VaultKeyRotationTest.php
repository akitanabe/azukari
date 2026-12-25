<?php

declare(strict_types=1);

use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

beforeEach(function (): void {
    $this->oldToken = $this->vault->issue($this->admin, sample_address());

    $original = address_keys();
    $this->dataKeys = ['data-1' => $original->dataKey('data-1'), 'data-2' => str_repeat('n', times: 32)];
    $keys = $this->createStub(VaultKeyProvider::class);
    $keys->method('activeTokenKeyVersion')->willReturn($original->activeTokenKeyVersion());
    $keys->method('tokenKey')->willReturnCallback($original->tokenKey(...));
    $keys->method('activeDataKeyVersion')->willReturn('data-2');
    $keys->method('dataKey')->willReturnCallback(
        fn(string $version): string => $this->dataKeys[$version] ?? throw new RuntimeException('Key unavailable'),
    );

    $schema = AddressVault::schema();
    $store = vault_store($this->database->connect(), $schema);
    $this->rotated = new Vault($store, $schema, address_authorizer(), $keys);
    $this->newToken = $this->rotated->issue($this->admin, array_replace(sample_address(), ['city' => '大阪市']));
})->with('databases');

it('reads old and new records together using each stored data key version', function (): void {
    $old = $this->rotated->resolve($this->admin, $this->oldToken);
    [$first, $second] = $this->rotated->resolveMany($this->admin, [$this->newToken, $this->oldToken]);

    expect($old->read('city')->value)
        ->toBe('千代田区')
        ->and($first->read('city')->value)
        ->toBe('大阪市')
        ->and($second->read('city')->value)
        ->toBe('千代田区');
})->group('Azukari.Record.PayloadVersion');

it('stores new writes and counts encryption attempts under the new data key only', function (): void {
    $this->rotated->issue($this->admin, sample_address());

    $records = $this->pdo
        ->query('SELECT key_version, COUNT(*) FROM address_vault GROUP BY key_version')
        ->fetchAll(PDO::FETCH_KEY_PAIR);
    $usage = $this->pdo
        ->query('SELECT key_version, attempts FROM vault_encryption_usage')
        ->fetchAll(PDO::FETCH_KEY_PAIR);

    expect($records)->toEqual(['data-1' => 1, 'data-2' => 2])->and($usage)->toEqual(['data-1' => 1, 'data-2' => 2]);
})->group('Azukari.Storage.EncryptionUsage', 'Azukari.Record.PayloadVersion');

it('fails only the old record read when the old data key is unavailable', function (): void {
    unset($this->dataKeys['data-1']);
    [$old, $new] = $this->rotated->resolveMany($this->admin, [$this->oldToken, $this->newToken]);

    expect(fn() => $old->read('city'))->toThrow(VaultException::class)->and($new->read('city')->value)->toBe('大阪市');
})->group('Azukari.Record.PayloadVersion', 'Azukari.Vault.StoredRead');
