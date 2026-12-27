<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\TokenAnchorAuthorizer;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Storage\TokenAnchorStore;
use Azukari\Core\Storage\VaultStore;
use Azukari\Core\Token;
use Azukari\Core\TokenAnchor;
use Azukari\Core\TokenAnchorManager;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

it('keeps anchor lookups distinct from record lookups and hides the handle when debugging', function (): void {
    $value = str_repeat('00ff', times: 16);
    $key = str_repeat('k', times: 32);
    $anchor = new TokenAnchor($value);
    $digest = hash_hmac('sha256', "Azukari.TokenAnchor\0" . hex2bin($value), $key);

    expect($anchor->value)
        ->toBe($value)
        ->and(print_r($anchor, return: true))
        ->not->toContain($value)->and($anchor->lookupHash($key))->toBe($digest)
        ->not->toBe(new Token($value)->lookupHash($key));
});

it('rejects missing anchor support before requesting keys or looking up the handle', function (): void {
    $schema = AddressVault::schema();
    $admin = new AccessContext('admin');
    $anchor = new TokenAnchor(str_repeat('b', times: 64));
    $keys = $this->createMock(VaultKeyProvider::class);
    $keys->expects($this->never())->method('activeTokenKeyVersion');
    $plain = $this->createStub(VaultStore::class);
    $plain->method('schemaName')->willReturn($schema->name);
    $supported = $this->createMock(TokenAnchorStore::class);
    $supported->method('schemaName')->willReturn($schema->name);
    $supported->expects($this->never())->method('findAnchor');
    $policy = combined_authorizer($this->createStub(TokenAnchorAuthorizer::class));
    $missingStore = new Vault($plain, $schema, $policy, $keys);
    $missingPolicy = new Vault($supported, $schema, address_authorizer(), $keys);

    expect(fn() => $missingStore->issueWithAnchor($admin, $anchor, sample_address()))
        ->toThrow(VaultException::class)
        ->and(fn() => $missingPolicy->issueWithAnchor($admin, $anchor, sample_address()))
        ->toThrow(VaultException::class);
})->group('Azukari.Vault.TokenAnchor');

it('checks for a caller transaction before asking the store to revoke an anchor', function (): void {
    $store = $this->createMock(TokenAnchorStore::class);
    $store->expects($this->once())->method('requireOutsideTransaction')->willThrowException(new VaultException());
    $store->expects($this->never())->method('transaction');
    $manager = new TokenAnchorManager($store, $this->createStub(TokenAnchorAuthorizer::class), address_keys());
    $anchor = new TokenAnchor(str_repeat('a', times: 64));

    expect(fn() => $manager->revoke(new AccessContext('admin'), $anchor))->toThrow(VaultException::class);
})->group('Azukari.Storage.TransactionBoundary', 'Azukari.Storage.GuardedOperations');

it('rejects malformed anchors and invalid lookup keys', function (): void {
    $value = str_repeat('a', times: 64);
    foreach (['', strtoupper($value), $value . "\n", substr($value, offset: 1), $value . '0'] as $invalid) {
        expect(fn() => new TokenAnchor($invalid))->toThrow(VaultException::class);
    }
    foreach ([31, 33] as $length) {
        expect(fn() => new TokenAnchor($value)->lookupHash(str_repeat('k', $length)))->toThrow(VaultException::class);
    }
});
