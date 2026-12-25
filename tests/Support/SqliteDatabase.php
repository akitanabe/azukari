<?php

declare(strict_types=1);

final class SqliteDatabase
{
    private readonly string $path;

    public function __construct()
    {
        $this->path = tempnam(sys_get_temp_dir(), prefix: 'vault-test-');
    }

    public function connect(): PDO
    {
        $pdo = new PDO('sqlite:' . $this->path);
        $pdo->exec('PRAGMA foreign_keys = ON');

        return $pdo;
    }

    public function migrate(PDO $pdo): void
    {
        $pdo->exec(file_get_contents(__DIR__ . '/../../example/migrations/001_address.sql'));
    }

    public function migrateIndexes(PDO $pdo): void
    {
        $pdo->exec(file_get_contents(__DIR__ . '/../../example/migrations/002_blind_indexes.sql'));
    }

    public function cleanup(PDO $pdo): void
    {
        unlink($this->path);
    }
}
