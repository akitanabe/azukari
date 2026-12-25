<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;

require_once __DIR__ . '/Support/SqliteDatabase.php';
require_once __DIR__ . '/Support/MysqlDatabase.php';

dataset('databases', ['sqlite' => SqliteDatabase::class, 'mysql' => MysqlDatabase::class]);

pest()->in('Integration/Sqlite', 'Example')->beforeEach(function (): void {
    $this->database = new SqliteDatabase();
});

pest()->in('Integration/Mysql')->beforeEach(function (): void {
    $this->database = new MysqlDatabase();
});

pest()->in('Integration/Shared')->beforeEach(function (): void {
    $database = $this->providedData()[0];
    $this->database = new $database();
});

pest()
    ->in('Integration', 'Example')
    ->beforeEach(function (): void {
        $this->pdo = $this->database->connect();
        $this->database->migrate($this->pdo);
        $this->vault = address_vault($this->pdo);
        $this->admin = new AccessContext('admin');
    })
    ->afterEach(function (): void {
        if (($this->pdo ?? null) instanceof PDO) {
            $this->database->cleanup($this->pdo);
        }
    });
