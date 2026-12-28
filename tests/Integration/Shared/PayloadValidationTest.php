<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Record\ValueState;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;

beforeEach(function (): void {
    $this->database->migrateIndexes($this->pdo);
    $old = new Schema(
        'address',
        ['city' => false, 'building' => true],
        referenceKey: null,
        blindIndexes: [SearchIndex::exact('city')],
    );
    $this->writer = new Vault(vault_store($this->pdo, $old), $old, address_authorizer(), address_keys());

    // A field that allowed null at issuance now requires a string. Only city is visible.
    $this->current = new Schema(
        'address',
        ['city' => false, 'building' => false],
        referenceKey: null,
        blindIndexes: [SearchIndex::exact('city')],
    );
    $this->store = vault_store($this->database->connect(), $this->current);
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy->method('authorize')->willReturn(new AccessDecision(true, ['city' => Disclosure::Full]));
    $this->reader = new Vault($this->store, $this->current, $policy, address_keys());
    $this->search = new VaultSearch($this->store, $this->current, $policy, address_keys());
})->with('databases');

it('rejects a matching record with an invalid hidden field on read and stops iteration', function (): void {
    $this->writer->issue($this->admin, ['city' => '東京', 'building' => '本館']);
    $invalid = $this->writer->issue($this->admin, ['city' => '東京', 'building' => null]);
    $held = $this->reader->resolve($this->admin, $invalid);

    expect(fn() => $held->read('city'))
        ->toThrow(VaultException::class)
        ->and(fn() => iterator_to_array($this->search->searchExact($this->admin, 'city', '東京')))
        ->toThrow(VaultException::class);
})->group('Azukari.Record.PayloadValidation', 'Azukari.Vault.StoredSearch', 'Azukari.Search.SearchFailure');

it('skips disclosure validation for a nonmatch without losing an authorized match', function (): void {
    $this->writer->issue($this->admin, ['city' => '東京', 'building' => '本館']);
    $tag = $this->pdo->query('SELECT tag FROM vault_blind_indexes')->fetchColumn();
    $this->writer->issue($this->admin, ['city' => '大阪', 'building' => null]);
    // Both rows are candidates. Only the exact match should reach Schema::disclose.
    $this->pdo->prepare('UPDATE vault_blind_indexes SET tag = ?')->execute([$tag]);

    $matches = iterator_to_array($this->search->searchExact($this->admin, 'city', '東京'));
    expect($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read('city')->value)
        ->toBe('東京')
        ->and($matches[0]->read('building')->disclosure)
        ->toBe(Disclosure::Denied);
})->group('Azukari.Record.PayloadValidation', 'Azukari.Vault.StoredSearch', 'Azukari.Search.DecryptionOrder');

it('discloses a newly required field as missing in older records on both read paths', function (): void {
    $old = new Schema('address', ['city' => false], referenceKey: null, blindIndexes: [SearchIndex::exact('city')]);
    $writer = new Vault(vault_store($this->pdo, $old), $old, address_authorizer(), address_keys());
    $token = $writer->issue($this->admin, ['city' => '東京']);
    $reader = new Vault($this->store, $this->current, address_authorizer(), address_keys());
    $search = new VaultSearch($this->store, $this->current, address_authorizer(), address_keys());

    $resolved = $reader->resolve($this->admin, $token)->read('building');
    $matches = iterator_to_array($search->searchExact($this->admin, 'city', '東京'));
    expect($resolved->state)
        ->toBe(ValueState::Missing)
        ->and($resolved->value)
        ->toBeNull()
        ->and($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read('building'))
        ->toEqual($resolved);
})->group('Azukari.Record.PayloadValidation', 'Azukari.Vault.StoredSearch', 'Azukari.Record.DiscloseField');
