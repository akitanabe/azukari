<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use SensitiveParameter;

/** @phpstan-import-type StoredRecord from VaultStore */
interface BatchVaultStore extends VaultStore
{
    /**
     * Retrieve the matching records for this schema and token key version.
     *
     * @param list<string> $tokenHashes
     * @return array<string, StoredRecord> Records keyed by token hash. Missing records are omitted.
     */
    public function findRecords(#[SensitiveParameter] array $tokenHashes, string $version): array;
}
