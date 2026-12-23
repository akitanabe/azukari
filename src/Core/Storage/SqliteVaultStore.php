<?php

declare(strict_types=1);

namespace App\Core\Storage;

use App\Core\Record\Schema;
use App\Core\VaultException;
use Closure;
use PDO;
use PDOStatement;
use SensitiveParameter;
use Throwable;

/**
 * Uses a dedicated SQLite connection in exception mode for the registered schema.
 */
final readonly class SqliteVaultStore implements BatchVaultStore
{
    private const int MAX_ENCRYPTION_ATTEMPTS = 16_777_216;

    private string $payloadTable;

    public function __construct(
        private PDO $pdo,
        private Schema $schema,
    ) {
        if (
            $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite'
            || $pdo->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION
        ) {
            throw new VaultException();
        }

        $this->payloadTable = $schema->name . '_vault';
    }

    public function schemaName(): string
    {
        return $this->schema->name;
    }

    public function requireOutsideTransaction(): void
    {
        if ($this->pdo->inTransaction()) {
            throw new VaultException();
        }
    }

    public function insert(
        string $id,
        #[SensitiveParameter]
        string $tokenHash,
        string $tokenKeyVersion,
        #[SensitiveParameter]
        array $payload,
    ): void {
        $this->transaction(function () use ($id, $tokenHash, $tokenKeyVersion, $payload): void {
            $this->execute('INSERT INTO vault_tokens (id, token_hash, token_key_version, schema_name, created_at)
                 VALUES (?, ?, ?, ?, ?)', [
                $id,
                $tokenHash,
                $tokenKeyVersion,
                $this->schema->name,
                gmdate('Y-m-d\TH:i:s\Z'),
            ]);
            $statement = $this->pdo->prepare(
                "INSERT INTO {$this->payloadTable} (vault_id, payload, key_version, format_version)
                 VALUES (?, ?, ?, ?)",
            );
            $statement->bindValue(1, $id);
            $statement->bindValue(2, $payload['bytes'], PDO::PARAM_LOB);
            $statement->bindValue(3, $payload['keyVersion']);
            $statement->bindValue(4, $payload['formatVersion'], PDO::PARAM_INT);
            $statement->execute();
        });
    }

    public function findRecord(#[SensitiveParameter] string $tokenHash, string $version): array
    {
        return $this->findRecords([$tokenHash], $version)[$tokenHash] ?? throw new VaultException();
    }

    public function findRecords(#[SensitiveParameter] array $tokenHashes, string $version): array
    {
        $records = [];
        // Leave room for the version and schema even with SQLite's older 999-parameter default.
        foreach (array_chunk($tokenHashes, length: 500) as $hashes) {
            $placeholders = implode(', ', array_fill(start_index: 0, count: count($hashes), value: '?'));
            $parameters = $hashes;
            $parameters[] = $version;
            $parameters[] = $this->schema->name;
            $statement = $this->execute(
                "SELECT t.token_hash, t.id, t.revoked_at, p.payload, p.key_version, p.format_version
                 FROM vault_tokens AS t JOIN {$this->payloadTable} AS p ON p.vault_id = t.id
                 WHERE t.token_hash IN ({$placeholders}) AND t.token_key_version = ? AND t.schema_name = ?",
                $parameters,
            );
            while (($row = $statement->fetch(PDO::FETCH_ASSOC)) !== false) {
                if (
                    !is_string($row['token_hash'])
                    || !is_string($row['id'])
                    || $row['revoked_at'] !== null && !is_string($row['revoked_at'])
                    || !is_string($row['payload'])
                    || !is_string($row['key_version'])
                    || !is_int($row['format_version'])
                ) {
                    throw new VaultException();
                }
                $records[$row['token_hash']] = [
                    'id' => $row['id'],
                    'revoked_at' => $row['revoked_at'],
                    'payload' => $row['payload'],
                    'key_version' => $row['key_version'],
                    'format_version' => $row['format_version'],
                ];
            }
        }

        return $records;
    }

    public function revoke(string $id): void
    {
        $this->execute('UPDATE vault_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', [
            gmdate('Y-m-d\TH:i:s\Z'),
            $id,
        ]);
    }

    public function erase(string $id): void
    {
        $this->execute("DELETE FROM {$this->payloadTable} WHERE vault_id = ?", [$id]);
        $this->execute('DELETE FROM vault_tokens WHERE id = ?', [$id]);
    }

    public function reserveEncryptionAttempt(string $keyVersion): void
    {
        // Commit before encrypting so failed writes and retries still consume the key's budget.
        $statement = $this->pdo->prepare(
            'INSERT INTO vault_encryption_usage (key_version, attempts) VALUES (?, 1)
             ON CONFLICT (key_version) DO UPDATE SET attempts = attempts + 1 WHERE attempts < ?',
        );
        $statement->bindValue(1, $keyVersion);
        $statement->bindValue(2, self::MAX_ENCRYPTION_ATTEMPTS, PDO::PARAM_INT);
        $statement->execute();
        if ($statement->rowCount() !== 1) {
            throw new VaultException();
        }
    }

    public function transaction(Closure $write): void
    {
        $this->pdo->beginTransaction();
        try {
            $write();
            $this->pdo->commit();
        } catch (Throwable $failure) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }

            throw $failure;
        }
    }

    /** @param list<string> $parameters */
    private function execute(string $sql, #[SensitiveParameter] array $parameters): PDOStatement
    {
        $statement = $this->pdo->prepare($sql);
        $statement->execute($parameters);

        return $statement;
    }
}
