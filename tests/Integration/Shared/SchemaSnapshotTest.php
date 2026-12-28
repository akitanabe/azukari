<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;

beforeEach()->with('databases');

it('uses the original mask even when its reference changes before the first read', function (): void {
    $mask = static fn(string $code): string => substr($code, offset: 0, length: 3) . '-****';
    $schema = new Schema('address', ['postal_code' => false], referenceKey: null, masks: ['postal_code' => &$mask]);
    $vault = new Vault(vault_store($this->pdo, $schema), $schema, address_authorizer(), address_keys());
    $token = $vault->issue($this->admin, ['postal_code' => '100-0001']);
    $record = $vault->resolve(new AccessContext('operator'), $token);

    $mask = static fn(string $code): string => $code;
    $field = $record->read('postal_code');
    expect($field->disclosure)->toBe(Disclosure::Masked)->and($field->value)->toBe('100-****');
})->group('Azukari.Record.SchemaSnapshot');

it('keeps the original nullability rules when issuing records', function (): void {
    $city = false;
    $building = true;
    $schema = new Schema('address', ['city' => &$city, 'building' => &$building], referenceKey: null);
    $vault = new Vault(vault_store($this->pdo, $schema), $schema, address_authorizer(), address_keys());

    $city = true;
    $building = false;
    expect(fn() => $vault->issue($this->admin, ['city' => null, 'building' => 'A']))->toThrow(VaultException::class);
    $token = $vault->issue($this->admin, ['city' => '東京', 'building' => null]);
    expect($schema->fields())
        ->toBe(['city', 'building'])
        ->and($vault->resolve($this->admin, $token)->read('building')->value)
        ->toBeNull();
})->group('Azukari.Record.SchemaSnapshot');

it('keeps the original index list for both issuance and search', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $index = SearchIndex::exact('building');
    $schema = new Schema(
        'address',
        ['city' => false, 'street' => false, 'building' => false],
        referenceKey: null,
        blindIndexes: [&$index, SearchIndex::exact('city')],
    );
    $store = vault_store($this->pdo, $schema);
    $vault = new Vault($store, $schema, address_authorizer(), address_keys());
    $search = new VaultSearch($store, $schema, address_authorizer(), address_keys());

    $index = SearchIndex::exact('street');
    $vault->issue($this->admin, ['city' => '東京', 'street' => '駅前', 'building' => 'A']);
    expect($schema->blindIndexes)
        ->toEqual([SearchIndex::exact('building'), SearchIndex::exact('city')])
        ->and(iterator_count($search->searchExact($this->admin, 'building', 'A')))
        ->toBe(1)
        ->and(fn() => $search->searchExact($this->admin, 'street', '駅前')->rewind())
        ->toThrow(VaultException::class);
})->group('Azukari.Record.SchemaSnapshot');
