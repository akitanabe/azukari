<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use Azukari\Core\Record\Schema;
use Azukari\Core\VaultException;
use Closure;
use PDO;
use PDOStatement;
use SensitiveParameter;
use Throwable;

/** @internal Shared record persistence for PDO stores. */
abstract readonly class PdoVaultStore implements BatchVaultStore, BlindIndexStore
{
    use PdoRecordLookup;

    protected const int MAX_ENCRYPTION_ATTEMPTS = 16_777_216;

    private string $payloadTable;

    protected function __construct(
        protected PDO $pdo,
        private Schema $schema,
        string $driver,
    ) {
        if (
            $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== $driver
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

    /** @param list<string> $tags */
    public function insert(
        string $id,
        #[SensitiveParameter]
        string $tokenHash,
        string $tokenKeyVersion,
        #[SensitiveParameter]
        array $payload,
        #[SensitiveParameter]
        array $tags = [],
    ): void {
        $this->transaction(function () use ($id, $tokenHash, $tokenKeyVersion, $payload, $tags): void {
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
            foreach ($tags as $tag) {
                $this->execute('INSERT INTO vault_blind_indexes (tag, vault_id) VALUES (?, ?)', [$tag, $id]);
            }
        });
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
