<?php

declare(strict_types=1);

namespace App;

use Closure;
use PDO;
use PDOStatement;
use SensitiveParameter;
use Throwable;

/** @internal */
final readonly class SqliteVaultStore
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

    public function requireIdleConnection(): void
    {
        if ($this->pdo->inTransaction()) {
            throw new VaultException();
        }
    }

    /** @param array{bytes: string, keyVersion: string, formatVersion: int} $payload */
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

    /** @return array{id: string, revoked_at: ?string, payload: string, key_version: string, format_version: int} */
    public function findRecord(#[SensitiveParameter] string $tokenHash, string $version): array
    {
        $statement = $this->execute(
            "SELECT t.id, t.revoked_at, p.payload, p.key_version, p.format_version
             FROM vault_tokens AS t JOIN {$this->payloadTable} AS p ON p.vault_id = t.id
             WHERE t.token_hash = ? AND t.token_key_version = ? AND t.schema_name = ?",
            [$tokenHash, $version, $this->schema->name],
        );
        $record = $statement->fetch(PDO::FETCH_ASSOC);
        if (
            !is_array($record)
            || !is_string($record['id'])
            || $record['revoked_at'] !== null && !is_string($record['revoked_at'])
            || !is_string($record['payload'])
            || !is_string($record['key_version'])
            || !is_int($record['format_version'])
        ) {
            throw new VaultException();
        }

        return [
            'id' => $record['id'],
            'revoked_at' => $record['revoked_at'],
            'payload' => $record['payload'],
            'key_version' => $record['key_version'],
            'format_version' => $record['format_version'],
        ];
    }

    public function revoke(string $id): void
    {
        $this->execute('UPDATE vault_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', [
            gmdate('Y-m-d\TH:i:s\Z'),
            $id,
        ]);
    }

    /** Called in the same transaction as the authorized record lookup. */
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

    /** @param Closure(): void $write */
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
