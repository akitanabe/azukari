<?php

declare(strict_types=1);

final class MysqlDatabase
{
    private array $createdTables = [];

    public function connect(array $options = []): PDO
    {
        $dsn = getenv('VAULT_MYSQL_TEST_DSN');
        if ($dsn === false || $dsn === '') {
            test()->markTestSkipped('Set VAULT_MYSQL_TEST_DSN to an empty MySQL test database.');
        }

        $user = getenv('VAULT_MYSQL_TEST_USER');
        $password = getenv('VAULT_MYSQL_TEST_PASSWORD');
        return new PDO(
            $dsn,
            $user === false ? '' : $user,
            $password === false ? '' : $password,
            $options + [PDO::ATTR_EMULATE_PREPARES => false],
        );
    }

    public function migrate(PDO $pdo): void
    {
        $this->createTables($pdo, '001_address.sql');
    }

    public function migrateAnchors(PDO $pdo): void
    {
        $sql = file_get_contents(__DIR__ . '/../../example/migrations/mysql/003_token_anchors.sql');
        [$create, $alter] = explode(';', $sql, limit: 2);
        $pdo->exec($create);
        // cleanup() runs in reverse. Appending the parent would violate the foreign key on vault_tokens.
        array_unshift($this->createdTables, 'vault_token_anchors');
        $pdo->exec($alter);
    }

    public function migrateContact(PDO $pdo): void
    {
        $pdo->exec('CREATE TABLE contact_vault LIKE address_vault');
        $this->createdTables[] = 'contact_vault';
    }

    public function migrateIndexes(PDO $pdo): void
    {
        $this->createTables($pdo, '002_blind_indexes.sql');
    }

    private function createTables(PDO $pdo, string $file): void
    {
        $migration = file_get_contents(__DIR__ . '/../../example/migrations/mysql/' . $file);
        foreach (explode(';', $migration) as $sql) {
            $sql = trim($sql);
            if ($sql === '') {
                continue;
            }
            if (preg_match('/\ACREATE TABLE ([a-z_]+)\b/', $sql, $matches) !== 1) {
                throw new RuntimeException('Expected a CREATE TABLE statement in the MySQL test migration.');
            }
            $pdo->exec($sql);
            $this->createdTables[] = $matches[1];
        }
    }

    public function cleanup(PDO $pdo): void
    {
        foreach (array_reverse($this->createdTables) as $table) {
            $pdo->exec("DROP TABLE {$table}");
        }
    }
}
