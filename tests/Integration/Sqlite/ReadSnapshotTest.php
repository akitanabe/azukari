<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\VaultException;

it('lets a new read observe a committed change while an earlier search is paused', function (string $change): void {
    $this->pdo->exec('PRAGMA journal_mode = WAL');
    $this->database->migrateIndexes($this->pdo);
    $writer = indexed_vault($this->database->connect());
    $token = $writer->issue($this->admin, ['city' => '東京', 'building' => null]);
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy
        ->method('authorize')
        ->willReturnCallback(static function (AccessRequest $request): AccessDecision {
            if ($request->operation === Operation::Search && $request->vaultId !== null) {
                Fiber::suspend('candidate');
            }
            return address_authorizer()->authorize($request);
        });
    $search = indexed_vault_search($this->pdo, $policy);
    $pending = new Fiber(fn(): array => iterator_to_array($search->searchExact($this->admin, 'city', '東京')));
    expect($pending->start())->toBe('candidate')->and($this->pdo->inTransaction())->toBeFalse();

    $writer->$change($this->admin, $token);
    $reader = indexed_vault($this->pdo);
    expect(fn() => $reader->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $reader->resolveMany($this->admin, [$token]))
        ->toThrow(VaultException::class)
        ->and(iterator_to_array(indexed_vault_search($this->pdo)->searchExact($this->admin, 'city', '東京')))
        ->toBe([]);

    $pending->resume();
    expect($pending->getReturn())->toHaveCount(1);
})->with(['revoke', 'erase'])->group('Azukari.Storage.ReadSnapshot', 'Azukari.Vault.ReadConsistency');
