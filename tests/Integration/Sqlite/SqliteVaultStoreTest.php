<?php

declare(strict_types=1);

use Azukari\Core\VaultException;

it('rejects a read that would reuse a caller transaction snapshot from before revocation', function (): void {
    $this->pdo->exec('PRAGMA journal_mode = WAL');
    $token = $this->vault->issue($this->admin, sample_address());
    $reader = open_vault_database($this->path);
    $otherVault = address_vault($reader);
    $reader->beginTransaction();
    $reader->query('SELECT id FROM vault_tokens')->fetchColumn();

    $this->vault->revoke($this->admin, $token);

    expect(fn() => $otherVault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($reader->inTransaction())
        ->toBeTrue();

    $reader->rollBack();
});

it('rolls back both issuance and erasure when a storage write fails', function (): void {
    $this->pdo->exec(
        "CREATE TRIGGER reject_payload BEFORE INSERT ON address_vault BEGIN SELECT RAISE(ABORT, 'test'); END",
    );

    expect(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0);

    $this->pdo->exec('DROP TRIGGER reject_payload');
    $token = $this->vault->issue($this->admin, sample_address());
    $this->pdo->exec(
        "CREATE TRIGGER reject_erase BEFORE DELETE ON vault_tokens BEGIN SELECT RAISE(ABORT, 'test'); END",
    );

    expect(fn() => $this->vault->erase($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区');
});

it('rejects issuance after the data key reaches its encryption limit across connections', function (): void {
    $this->pdo->exec("INSERT INTO vault_encryption_usage (key_version, attempts) VALUES ('data-1', 16777215)");
    $otherVault = address_vault(open_vault_database($this->path));
    $token = $otherVault->issue($this->admin, sample_address());

    expect(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区');
});
