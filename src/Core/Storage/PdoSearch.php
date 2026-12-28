<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use PDO;
use SensitiveParameter;

/** @internal */
trait PdoSearch
{
    public function candidates(#[SensitiveParameter] string $tag): iterable
    {
        $after = '';
        $limit = 100;
        do {
            $rows = $this->candidateBatch($tag, $after, $limit);
            foreach ($rows as $row) {
                yield self::storedRecord($row);
            }
            $after = $rows[$limit - 1]['id'] ?? null;
        } while ($after !== null);
    }

    /** @return list<array{id: string, ...}> */
    private function candidateBatch(#[SensitiveParameter] string $tag, string $after, int $limit): array
    {
        // A caller can change connection settings or start a transaction between yields.
        $this->requireOutsideTransaction();
        $tokens = $this->tokenSource();
        $statement = $this->execute(
            "SELECT t.id AS id, t.revoked_at AS revoked_at, p.payload AS payload,
                    p.key_version AS key_version, p.format_version AS format_version
             FROM vault_blind_indexes AS i
             JOIN {$tokens} AS t ON t.id = i.vault_id
             JOIN {$this->payloadTable} AS p ON p.vault_id = t.id
             WHERE i.tag = ? AND t.schema_name = ? AND t.revoked_at IS NULL AND i.vault_id > ?
             ORDER BY i.vault_id LIMIT {$limit}",
            [$tag, $this->schema->name, $after],
        );
        // Drain each bounded SELECT before yielding so SQLite releases its read snapshot.
        /** @var list<array{id: string, ...}> */
        return $statement->fetchAll(PDO::FETCH_ASSOC);
    }
}
