<?php

declare(strict_types=1);

use Azukari\Core\VaultException;

it('rolls back issuance and retains the encryption attempt when the payload write fails', function (): void {
    $this->pdo->exec('ALTER TABLE address_vault ADD CONSTRAINT reject_payload CHECK (format_version = 2)');

    expect(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and((int) $this->pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(1);

    $this->pdo->exec('ALTER TABLE address_vault DROP CHECK reject_payload');
    $token = $this->vault->issue($this->admin, sample_address());
    expect($this->vault->resolve($this->admin, $token)->read('city')->value)->toBe('千代田区');
});

it('enforces the encryption attempt limit with MySQL found rows enabled', function (): void {
    $otherConnection = $this->database->connect([Pdo\Mysql::ATTR_FOUND_ROWS => true]);
    $otherVault = address_vault($otherConnection);
    $this->pdo->exec("INSERT INTO vault_encryption_usage (key_version, attempts) VALUES ('data-1', 16777215)");

    $this->vault->issue($this->admin, sample_address());

    expect(fn() => $otherVault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(16_777_216);
});
