<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

beforeEach(function (): void {
    $this->token = $this->vault->issue($this->admin, sample_address());
    $id = $this->pdo->query('SELECT id FROM vault_tokens')->fetchColumn();
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy
        ->method('authorize')
        ->willReturnCallback(static function (AccessRequest $request) use ($id): AccessDecision {
            $allowed = match ($request->context->subjectId) {
                'reader' => Operation::Resolve,
                'revoker' => Operation::Revoke,
                'eraser' => Operation::Erase,
                default => null,
            };

            return new AccessDecision($request->vaultId === $id && $request->operation === $allowed, [
                'city' => Disclosure::Full,
            ]);
        });
    $schema = AddressVault::schema();
    $this->restricted = new Vault(vault_store($this->database->connect(), $schema), $schema, $policy, address_keys());
})->with('databases');

it('allows a reader to resolve but never revoke or erase', function (): void {
    $reader = new AccessContext('reader');

    expect(fn() => $this->restricted->revoke($reader, $this->token))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->restricted->erase($reader, $this->token))
        ->toThrow(VaultException::class)
        ->and($this->restricted->resolve($reader, $this->token)->read('city')->value)
        ->toBe('千代田区');
})->group('Azukari.Authorization.OperationAuthorization');

it('allows revocation without read or erasure permission', function (): void {
    $revoker = new AccessContext('revoker');
    expect(fn() => $this->restricted->resolve($revoker, $this->token))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->restricted->erase($revoker, $this->token))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($this->admin, $this->token)->read('city')->value)
        ->toBe('千代田区');

    $this->restricted->revoke($revoker, $this->token);

    expect(fn() => $this->vault->resolve($this->admin, $this->token))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens WHERE revoked_at IS NOT NULL')->fetchColumn())
        ->toBe(1)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(1);
})->group('Azukari.Authorization.OperationAuthorization');

it('allows erasure without read or revocation permission', function (): void {
    $eraser = new AccessContext('eraser');
    expect(fn() => $this->restricted->resolve($eraser, $this->token))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->restricted->revoke($eraser, $this->token))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($this->admin, $this->token)->read('city')->value)
        ->toBe('千代田区');

    $this->restricted->erase($eraser, $this->token);

    expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(0);
})->group('Azukari.Authorization.OperationAuthorization');
