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

    /** @return iterable<StoredRecord> Active candidates for this schema, ordered by ID. */
    public function candidates(#[SensitiveParameter] string $tag): iterable;
}
