<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use Azukari\Core\Record\Schema;
use Azukari\Core\VaultException;
use PDO;

/**
 * Uses a dedicated pdo_mysql connection in exception mode with autocommit and strict SQL mode.
 * The schema name may use up to 58 bytes and key version identifiers up to 255 bytes.
 */
final readonly class MysqlVaultStore extends PdoVaultStore
{
    public function __construct(PDO $pdo, Schema $schema)
    {
        parent::__construct($pdo, $schema, 'mysql');
        if (!(bool) $pdo->getAttribute(PDO::ATTR_AUTOCOMMIT) || strlen($schema->name) > 58) {
            throw new VaultException();
        }
    }

    public function reserveEncryptionAttempt(string $keyVersion): void
    {
        // Count only the guarded update. An upsert's affected-row count depends on CLIENT_FOUND_ROWS.
        $this->transaction(function () use ($keyVersion): void {
            $seed = $this->pdo->prepare('INSERT INTO vault_encryption_usage (key_version, attempts) VALUES (?, 0)
                 ON DUPLICATE KEY UPDATE attempts = attempts');
            $seed->execute([$keyVersion]);

            $increment = $this->pdo->prepare(
                'UPDATE vault_encryption_usage SET attempts = attempts + 1 WHERE key_version = ? AND attempts < ?',
            );
            $increment->bindValue(1, $keyVersion);
            $increment->bindValue(2, self::MAX_ENCRYPTION_ATTEMPTS, PDO::PARAM_INT);
            $increment->execute();
            if ($increment->rowCount() !== 1) {
                throw new VaultException();
            }
        });
    }
}
