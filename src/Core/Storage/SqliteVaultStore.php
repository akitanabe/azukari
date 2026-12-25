<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use Azukari\Core\Record\Schema;
use Azukari\Core\VaultException;
use PDO;

/** Uses a dedicated SQLite connection in exception mode for the registered schema. */
final readonly class SqliteVaultStore extends PdoVaultStore
{
    public function __construct(PDO $pdo, Schema $schema)
    {
        parent::__construct($pdo, $schema, 'sqlite');
    }

    public function reserveEncryptionAttempt(string $keyVersion): void
    {
        // Commit before encrypting so failed writes and retries still consume the key's budget.
        $statement = $this->pdo->prepare('INSERT INTO vault_encryption_usage (key_version, attempts) VALUES (?, 1)
             ON CONFLICT (key_version) DO UPDATE SET attempts = attempts + 1 WHERE attempts < ?
             RETURNING attempts');
        $statement->bindValue(1, $keyVersion);
        $statement->bindValue(2, self::MAX_ENCRYPTION_ATTEMPTS, PDO::PARAM_INT);
        $statement->execute();
        // RETURNING yields no row at the limit, independent of PRAGMA count_changes.
        if ($statement->fetchAll(PDO::FETCH_COLUMN) === []) {
            throw new VaultException();
        }
    }
}
