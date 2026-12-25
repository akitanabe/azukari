<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

beforeEach()->with('databases');

it('stops authorizing at the first failing occurrence without returning earlier records', function (
    string $_database,
    string $failure,
): void {
    $first = $this->vault->issue($this->admin, sample_address());
    $firstId = $this->pdo->query('SELECT id FROM vault_tokens')->fetchColumn();
    $next = $this->vault->issue($this->admin, sample_address());
    $ids = $this->pdo->query('SELECT id FROM vault_tokens')->fetchAll(PDO::FETCH_COLUMN);
    $nextId = array_values(array_diff($ids, [$firstId]))[0];
    if ($failure === 'missing') {
        $this->vault->erase($this->admin, $next);
    }
    if ($failure === 'revoked') {
        $this->vault->revoke($this->admin, $next);
    }

    $requests = [];
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy
        ->method('authorize')
        ->willReturnCallback(static function (AccessRequest $request) use (
            &$requests,
            $nextId,
            $failure,
        ): AccessDecision {
            $requests[] = $request;
            if ($request->vaultId === $nextId && $failure === 'exception') {
                throw new RuntimeException('Policy unavailable');
            }
            return new AccessDecision($request->vaultId !== $nextId);
        });
    $schema = AddressVault::schema();
    $vault = new Vault(vault_store($this->pdo, $schema), $schema, $policy, address_keys());
    $context = new AccessContext('reader');
    $request = fn(string $id) => new AccessRequest($context, Operation::Resolve, 'address', $id, $schema->fields());
    $expected = [$request($firstId), $request($firstId)];
    if ($failure === 'denied' || $failure === 'exception') {
        $expected[] = $request($nextId);
    }

    expect(fn() => $vault->resolveMany($context, [$first, $first, $next, $first]))
        ->toThrow(VaultException::class)
        ->and($requests)
        ->toEqual($expected);
})->with(['missing', 'revoked', 'denied', 'exception'])->group('Azukari.Vault.BatchAuthorization');
