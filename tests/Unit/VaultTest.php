<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Record\Schema;
use Azukari\Core\Storage\BatchVaultStore;
use Azukari\Core\Storage\BlindIndexStore;
use Azukari\Core\Storage\VaultStore;
use Azukari\Core\Token;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;

it('requires both store and key support when writing indexed records', function (): void {
    $plainStore = $this->createStub(VaultStore::class);
    $plainStore->method('schemaName')->willReturn('address');
    $indexedStore = $this->createStub(BlindIndexStore::class);
    $indexedStore->method('schemaName')->willReturn('address');
    $plainKeys = $this->createStub(VaultKeyProvider::class);

    expect(fn() => new Vault($plainStore, indexed_schema(), address_authorizer(), address_keys()))
        ->toThrow(VaultException::class)
        ->and(fn() => new Vault($indexedStore, indexed_schema(), address_authorizer(), $plainKeys))
        ->toThrow(VaultException::class);
});

it('resolves tokens individually when the store has no batch support', function (): void {
    $token = new Token(str_repeat('a', times: 64));
    $keys = address_keys();
    $store = $this->createMock(VaultStore::class);
    $store->method('schemaName')->willReturn('address');
    $store
        ->expects($this->once())
        ->method('findRecord')
        ->with($token->lookupHash($keys->tokenKey('token-1')), 'token-1')
        ->willReturn([
            'id' => 'a',
            'revoked_at' => null,
            'payload' => 'encrypted',
            'key_version' => 'data-1',
            'format_version' => 1,
        ]);
    $vault = new Vault(
        $store,
        new Schema('address', ['city' => false], referenceKey: null),
        address_authorizer(),
        $keys,
    );

    expect($vault->resolveMany(new AccessContext('admin'), [$token]))->toHaveCount(1);
})->group('Azukari.Vault.BatchAuthorization', 'Azukari.Vault.BatchEquivalence');

it('requests one dense list of distinct hashes from a batch store and preserves duplicates in the result', function (): void {
    $first = new Token(str_repeat('a', times: 64));
    $second = new Token(str_repeat('b', times: 64));
    $keys = address_keys();
    $key = $keys->tokenKey('token-1');
    $a = $first->lookupHash($key);
    $b = $second->lookupHash($key);
    $row = ['revoked_at' => null, 'payload' => 'encrypted', 'key_version' => 'data-1', 'format_version' => 1];
    $store = $this->createMock(BatchVaultStore::class);
    $store->method('schemaName')->willReturn('address');
    $store->expects($this->never())->method('findRecord');
    $store
        ->expects($this->once())
        ->method('findRecords')
        ->with([$a, $b], 'token-1')
        ->willReturn([$a => ['id' => 'a'] + $row, $b => ['id' => 'b'] + $row]);
    $vault = new Vault(
        $store,
        new Schema('address', ['city' => false], referenceKey: null),
        address_authorizer(),
        $keys,
    );

    expect($vault->resolveMany(new AccessContext('admin'), [$first, $first, $second]))->toHaveCount(3);
})->group('Azukari.Vault.ResolveMany', 'Azukari.Vault.BatchEquivalence');

it('rejects an active transaction before asking the store to write', function (string $operation): void {
    $store = $this->createMock(VaultStore::class);
    $store->method('schemaName')->willReturn('address');
    $store->expects($this->once())->method('requireOutsideTransaction')->willThrowException(new VaultException());
    $store->expects($this->never())->method('transaction');
    $vault = new Vault(
        $store,
        new Schema('address', ['city' => false], referenceKey: null),
        address_authorizer(),
        address_keys(),
    );
    $token = new Token(str_repeat('a', times: 64));

    expect(fn() => $vault->$operation(new AccessContext('admin'), $token))->toThrow(VaultException::class);
})->with(['revoke', 'erase'])->group('Azukari.Storage.TransactionBoundary', 'Azukari.Storage.GuardedOperations');
