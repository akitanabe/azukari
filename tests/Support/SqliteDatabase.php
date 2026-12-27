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

    public function migrateAnchors(PDO $pdo): void
    {
        $pdo->exec(file_get_contents(__DIR__ . '/../../example/migrations/003_token_anchors.sql'));
    }

    public function migrateContact(PDO $pdo): void
    {
        $pdo->exec('CREATE TABLE contact_vault AS SELECT * FROM address_vault WHERE 0');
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
