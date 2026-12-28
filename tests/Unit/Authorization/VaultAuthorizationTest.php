<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Storage\BlindIndexStore;
use Azukari\Core\Storage\VaultStore;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;

it('does not consume an encryption attempt or insert a record when issuance is denied', function (): void {
    $store = $this->createMock(VaultStore::class);
    $store->method('schemaName')->willReturn('address');
    $store->expects($this->never())->method('reserveEncryptionAttempt');
    $store->expects($this->never())->method('insert');
    $context = new AccessContext('operator');
    $policy = $this->createMock(VaultAuthorizer::class);
    $policy
        ->expects($this->once())
        ->method('authorize')
        ->with(new AccessRequest($context, Operation::Issue, 'address', null, ['city']))
        ->willReturn(new AccessDecision(false));
    $vault = new Vault($store, new Schema('address', ['city' => false], referenceKey: null), $policy, address_keys());

    expect(fn() => $vault->issue($context, ['city' => '東京']))->toThrow(VaultException::class);
})->group(
    'Azukari.Authorization.OperationAuthorization',
    'Azukari.Authorization.RequestConsistency',
    'Azukari.Vault.Issue',
);

it('checks full permission for the requested field before fetching search candidates', function (
    AccessDecision $decision,
): void {
    $store = $this->createMock(BlindIndexStore::class);
    $store->method('schemaName')->willReturn('address');
    $store->expects($this->never())->method('candidates');
    $context = new AccessContext('operator');
    $policy = $this->createMock(VaultAuthorizer::class);
    $policy
        ->expects($this->once())
        ->method('authorize')
        ->with(new AccessRequest($context, Operation::Search, 'address', null, ['city']))
        ->willReturn($decision);
    $search = new VaultSearch($store, indexed_schema(), $policy, address_keys());

    $matches = $search->searchExact($context, 'city', '東京');
    expect($matches->rewind(...))->toThrow(VaultException::class);
})->with([
    'operation denied' => new AccessDecision(false, ['city' => Disclosure::Full]),
    'field omitted' => new AccessDecision(true),
    'different field' => new AccessDecision(true, ['building' => Disclosure::Full]),
    'masked only' => new AccessDecision(true, ['city' => Disclosure::Masked]),
    'field denied' => new AccessDecision(true, ['city' => Disclosure::Denied]),
])->group(
    'Azukari.Authorization.CanSearch',
    'Azukari.Authorization.RequestConsistency',
    'Azukari.Search.SearchEligibility',
    'Azukari.Search.StreamingSearch',
);

it('allows a search with full permission for just the selected field', function (): void {
    $store = $this->createMock(BlindIndexStore::class);
    $store->method('schemaName')->willReturn('address');
    $store->expects($this->once())->method('candidates')->willReturn([]);
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy->method('authorize')->willReturn(new AccessDecision(true, ['city' => Disclosure::Full]));
    $search = new VaultSearch($store, indexed_schema(), $policy, address_keys());

    $matches = $search->searchExact(new AccessContext('operator'), 'city', '東京');
    expect($matches)->toBeInstanceOf(Generator::class)->and(iterator_to_array($matches))->toBe([]);
})->group('Azukari.Authorization.CanSearch', 'Azukari.Search.SearchEligibility');
