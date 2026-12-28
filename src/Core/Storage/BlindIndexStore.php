<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use SensitiveParameter;

/** @phpstan-import-type StoredRecord from VaultStore */
interface BlindIndexStore extends VaultStore
{
    /**
     * Persist tags atomically with the record and remove them on erasure.
     * @param array{bytes: string, keyVersion: string, formatVersion: int} $payload
     * @param list<string> $tags
     */
    public function insert(
        string $id,
        #[SensitiveParameter]
        string $tokenHash,
        string $tokenKeyVersion,
        #[SensitiveParameter]
        array $payload,
        #[SensitiveParameter]
        array $tags = [],
    ): void;

    /**
     * Fetch bounded batches in ascending ID order, excluding revoked tokens and anchors
     * as of each fetch. Do not hold a read snapshot across batches.
     * @return iterable<StoredRecord>
     */
    public function candidates(#[SensitiveParameter] string $tag): iterable;
}
