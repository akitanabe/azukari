<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\VaultException;

beforeEach()->with('databases');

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
    $token = $this->vault->issue($this->admin, sample_address());
    $otherVault = address_vault($this->database->connect());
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

it('preserves the first revocation time and erases only the revoked record', function (): void {
    $otherConnection = $this->database->connect();
    $otherVault = address_vault($otherConnection);
    $tokyo = $this->vault->issue($this->admin, sample_address());
    $osaka = $this->vault->issue($this->admin, array_replace(sample_address(), ['prefecture' => '大阪府']));

    $this->vault->revoke($this->admin, $tokyo);
    // Make an accidental overwrite visible even when both calls run in the same second.
    $revokedAt = '2000-01-01T00:00:00Z';
    $update = $this->pdo->prepare('UPDATE vault_tokens SET revoked_at = ? WHERE revoked_at IS NOT NULL');
    $update->execute([$revokedAt]);
    expect($update->rowCount())->toBe(1);
    $this->vault->revoke($this->admin, $tokyo);

    expect($otherConnection->query('SELECT revoked_at FROM vault_tokens WHERE revoked_at IS NOT NULL')->fetchColumn())
        ->toBe($revokedAt)
        ->and(fn() => $otherVault->resolveMany($this->admin, [$osaka, $tokyo]))
        ->toThrow(VaultException::class);

    $this->vault->erase($this->admin, $tokyo);

    expect(fn() => $otherVault->resolve($this->admin, $tokyo))
        ->toThrow(VaultException::class)
        ->and($otherVault->resolve($this->admin, $osaka)->read('prefecture')->value)
        ->toBe('大阪府')
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(1)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(1);
});

it('requires authorization again for a revoked token and releases the transaction after denial', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $this->vault->revoke($this->admin, $token);
    $operator = new AccessContext('operator');
    $other = $this->database->connect();

    expect(fn() => $this->vault->revoke($operator, $token))
        ->toThrow(VaultException::class)
        ->and($this->pdo->inTransaction())
        ->toBeFalse()
        ->and(fn() => $this->vault->erase($operator, $token))
        ->toThrow(VaultException::class)
        ->and($this->pdo->inTransaction())
        ->toBeFalse()
        ->and((int) $other->query('SELECT COUNT(*) FROM vault_tokens WHERE revoked_at IS NOT NULL')->fetchColumn())
        ->toBe(1)
        ->and((int) $other->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(1);

    $this->vault->erase($this->admin, $token);
    expect((int) $other->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())->toBe(0);
});
