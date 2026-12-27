<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use Azukari\Core\VaultException;
use PDO;
use SensitiveParameter;

/** @internal */
trait PdoTokenAnchors
{
    public function insertAnchor(string $id, #[SensitiveParameter] string $hash, string $version): void
    {
        $this->execute('INSERT INTO vault_token_anchors (id, anchor_hash, token_key_version, created_at) VALUES (?, ?, ?, ?)', [
            $id,
            $hash,
            $version,
            gmdate('Y-m-d\TH:i:s\Z'),
        ]);
    }

    public function findAnchor(#[SensitiveParameter] string $hash, string $version): array
    {
        $row = $this->execute('SELECT id AS id, revoked_at AS revoked_at FROM vault_token_anchors
             WHERE anchor_hash = ? AND token_key_version = ?', [$hash, $version])->fetch(PDO::FETCH_ASSOC);
        if (
            !is_array($row)
            || !is_string($row['id'])
            || $row['revoked_at'] !== null && !is_string($row['revoked_at'])
        ) {
            throw new VaultException();
        }

        return ['id' => $row['id'], 'revoked_at' => $row['revoked_at']];
    }

    public function revokeAnchor(string $id): void
    {
        $this->execute('UPDATE vault_token_anchors SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', [
            gmdate('Y-m-d\TH:i:s\Z'),
            $id,
        ]);
    }

    public function insertWithAnchor(
        string $anchorId,
        #[SensitiveParameter]
        array $token,
        #[SensitiveParameter]
        array $payload,
        #[SensitiveParameter]
        array $tags,
    ): void {
        $this->transaction(function () use ($anchorId, $token, $payload, $tags): void {
            $id = $token['id'];
            // At READ COMMITTED an unlocked InnoDB read could miss a concurrent revocation.
            // SQLite already serializes writers.
            $suffix = $this->driver === 'mysql' ? ' FOR UPDATE' : ' RETURNING id';
            $insert = $this->execute(
                'INSERT INTO vault_tokens (id, token_hash, token_key_version, schema_name, created_at, anchor_id)
                 SELECT ?, ?, ?, ?, ?, id FROM vault_token_anchors WHERE id = ? AND revoked_at IS NULL' . $suffix,
                [$id, $token['hash'], $token['keyVersion'], $this->schema->name, gmdate('Y-m-d\TH:i:s\Z'), $anchorId],
            );
            // With PRAGMA count_changes enabled, SQLite's rowCount() can miss a successful insert.
            $inserted = $this->driver === 'mysql'
                ? $insert->rowCount() === 1
                : $insert->fetchAll(PDO::FETCH_COLUMN) === [$id];
            if (!$inserted) {
                throw new VaultException();
            }
            $this->insertPayload($id, $payload, $tags);
        });
    }
}
