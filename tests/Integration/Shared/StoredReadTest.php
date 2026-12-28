<?php

declare(strict_types=1);

use Azukari\Core\Cryptography\BlindIndexKeyProvider;
use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;

beforeEach(function (): void {
    $this->database->migrateIndexes($this->pdo);
    $this->schema = indexed_schema();
    $this->store = vault_store($this->pdo, $this->schema);
})->with('databases');

it('binds issuance, lazy loading and search to the same stored payload context', function (): void {
    $cipher = alternate_payload_cipher();
    $contexts = [];
    $spy = $this->createStub(PayloadCipher::class);
    $spy->method('formatVersion')->willReturn($cipher->formatVersion());
    foreach (['encrypt', 'decrypt'] as $operation) {
        $spy->method($operation)->willReturnCallback(static function (string $bytes, string $key, string $aad) use (
            $operation,
            $cipher,
            &$contexts,
        ): string {
            $contexts[] = [$operation, json_decode($aad, flags: JSON_THROW_ON_ERROR)];
            return $cipher->$operation($bytes, $key, $aad);
        });
    }

    $vault = new Vault($this->store, $this->schema, address_authorizer(), address_keys(), $spy);
    $search = new VaultSearch($this->store, $this->schema, address_authorizer(), address_keys(), $spy);
    $token = $vault->issue($this->admin, ['city' => '東京', 'building' => null]);
    $id = $this->pdo->query('SELECT id FROM vault_tokens')->fetchColumn();
    $context = ['payload', $id, 'address', 2, 'data-1'];
    $held = $vault->resolve($this->admin, $token);
    expect($contexts)->toBe([['encrypt', $context]]);
    expect($held->read('city')->value)
        ->toBe('東京')
        ->and(iterator_count($search->searchExact($this->admin, 'city', '東京')))
        ->toBe(1)
        ->and($contexts)
        ->toBe([['encrypt', $context], ['decrypt', $context], ['decrypt', $context]]);
})->group('Azukari.Vault.StoredRead', 'Azukari.Vault.StoredSearch');

it('retries a missing historical key on the same reader and caches only successful disclosures', function (): void {
    $original = address_keys();
    $cipher = alternate_payload_cipher();
    $writer = new Vault($this->store, $this->schema, address_authorizer(), $original, $cipher);
    $token = $writer->issue($this->admin, ['city' => '東京', 'building' => '本館']);

    $keys = $this->createStub(BlindIndexKeyProvider::class);
    $keys->method('activeTokenKeyVersion')->willReturn($original->activeTokenKeyVersion());
    $keys->method('tokenKey')->willReturnCallback($original->tokenKey(...));
    $keys->method('indexKey')->willReturn($original->indexKey());
    $keys->method('activeDataKeyVersion')->willReturn('data-2');
    $available = ['data-2' => str_repeat('n', times: 32)];
    $keys->method('dataKey')->willReturnCallback(static function (string $version) use (&$available): string {
        return $available[$version] ?? throw new RuntimeException('Key unavailable');
    });

    $vault = new Vault($this->store, $this->schema, address_authorizer(), $keys, $cipher);
    $search = new VaultSearch($this->store, $this->schema, address_authorizer(), $keys, $cipher);
    $held = $vault->resolve($this->admin, $token);
    expect(fn() => $held->read('city'))
        ->toThrow(VaultException::class)
        ->and(fn() => $search->searchExact($this->admin, 'city', '東京')->rewind())
        ->toThrow(VaultException::class);

    $available['data-1'] = $original->dataKey('data-1');
    expect($held->read('city')->value)->toBe('東京');
    $matches = iterator_to_array($search->searchExact($this->admin, 'city', '東京'));
    unset($available['data-1']);
    expect($matches)
        ->toHaveCount(1)
        ->and($held->read('building')->value)
        ->toBe('本館')
        ->and($matches[0]->read('building'))
        ->toEqual($held->read('building'));
})->group('Azukari.Vault.StoredRead', 'Azukari.Vault.StoredSearch');
