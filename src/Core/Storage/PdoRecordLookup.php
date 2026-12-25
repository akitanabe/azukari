<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use Azukari\Core\VaultException;
use PDO;
use SensitiveParameter;

/**
 * @internal
 * @phpstan-import-type StoredRecord from VaultStore
 */
trait PdoRecordLookup
{
    public function findRecord(#[SensitiveParameter] string $tokenHash, string $version): array
    {
        return $this->findRecords([$tokenHash], $version)[$tokenHash] ?? throw new VaultException();
    }

    public function findRecords(#[SensitiveParameter] array $tokenHashes, string $version): array
    {
        $records = [];
        // Keep lookups within SQLite's older 999-parameter default, including the version and schema.
        foreach (array_chunk($tokenHashes, length: 500) as $hashes) {
            $placeholders = implode(', ', array_fill(start_index: 0, count: count($hashes), value: '?'));
            $parameters = $hashes;
            $parameters[] = $version;
            $parameters[] = $this->schema->name;
            $statement = $this->execute("SELECT t.token_hash AS token_hash, t.id AS id, t.revoked_at AS revoked_at,
                        p.payload AS payload, p.key_version AS key_version, p.format_version AS format_version
                 FROM vault_tokens AS t JOIN {$this->payloadTable} AS p ON p.vault_id = t.id
                 WHERE t.token_hash IN ({$placeholders}) AND t.token_key_version = ? AND t.schema_name = ?", $parameters);
            while (($row = $statement->fetch(PDO::FETCH_ASSOC)) !== false) {
                if (!is_string($row['token_hash'])) {
                    throw new VaultException();
                }
                $records[$row['token_hash']] = self::storedRecord($row);
            }
        }

        return $records;
    }

    public function candidates(#[SensitiveParameter] string $tag): iterable
    {
        $statement = $this->execute(
            "SELECT t.id AS id, t.revoked_at AS revoked_at, p.payload AS payload,
                    p.key_version AS key_version, p.format_version AS format_version
             FROM vault_blind_indexes AS i
             JOIN vault_tokens AS t ON t.id = i.vault_id
             JOIN {$this->payloadTable} AS p ON p.vault_id = t.id
             WHERE i.tag = ? AND t.schema_name = ? AND t.revoked_at IS NULL ORDER BY t.id",
            [$tag, $this->schema->name],
        );
        // Finish the SELECT before callbacks can reuse this connection. An open SQLite
        // cursor can otherwise retain a snapshot even when inTransaction() is false.
        $candidates = [];
        while (($row = $statement->fetch(PDO::FETCH_ASSOC)) !== false) {
            $candidates[] = self::storedRecord($row);
        }

        yield from $candidates;
    }

    /**
     * @param array<string, mixed> $row
     * @return StoredRecord
     */
    private static function storedRecord(#[SensitiveParameter] array $row): array
    {
        if (
            !is_string($row['id'])
            || $row['revoked_at'] !== null && !is_string($row['revoked_at'])
            || !is_string($row['payload'])
            || !is_string($row['key_version'])
            || !is_int($row['format_version'])
        ) {
            throw new VaultException();
        }
        return [
            'id' => $row['id'],
            'revoked_at' => $row['revoked_at'],
            'payload' => $row['payload'],
            'key_version' => $row['key_version'],
            'format_version' => $row['format_version'],
        ];
    }
}
