<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\VaultException;

it('authorizes revocation and erasure independently of reads', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $operator = new AccessContext('operator');

    expect(fn() => $this->vault->revoke($operator, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->erase($operator, $token))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($operator, $token)->read('city')->value)
        ->toBe('千代田区');
});

it('makes revocation visible to the next read and allows erasing a revoked token', function (): void {
    $this->pdo->exec('PRAGMA journal_mode = WAL');
    $token = $this->vault->issue($this->admin, sample_address());
    $otherVault = address_vault(open_vault_database($this->path));
    $otherVault->resolve($this->admin, $token);

    $this->vault->revoke($this->admin, $token);
    $this->vault->revoke($this->admin, $token);

    expect(fn() => $otherVault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(1);

    $this->vault->erase($this->admin, $token);

    expect(fn() => $otherVault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(0)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0);
});
