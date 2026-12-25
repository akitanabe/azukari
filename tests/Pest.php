<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;

pest()
    ->in('Integration/Sqlite', 'Example')
    ->beforeEach(function (): void {
        $this->path = tempnam(sys_get_temp_dir(), prefix: 'vault-test-');
        $this->pdo = open_vault_database($this->path);
        $this->pdo->exec(file_get_contents(__DIR__ . '/../example/migrations/001_address.sql'));
        $this->vault = address_vault($this->pdo);
        $this->admin = new AccessContext('admin');
    })
    ->afterEach(function (): void {
        unset($this->vault, $this->pdo);
        unlink($this->path);
    });
