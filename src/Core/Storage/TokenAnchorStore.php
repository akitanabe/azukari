<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use SensitiveParameter;

/**
 * Shared anchors within one administrative domain. All readers in this domain
 * must enforce anchor state, including readers without an anchor authorizer.
 * Return an effective revocation timestamp for revoked anchors, exclude them
 * from search, and reject missing anchor references in the same read snapshot.
 */
interface TokenAnchorStore extends VaultStore
{
    /** Insert a new anchor. Never replace or reuse a previously issued ID. */
    public function insertAnchor(string $id, #[SensitiveParameter] string $hash, string $version): void;

    /**
     * Return the existing anchor, including revoked anchors. Fail on a miss.
     * @return array{id: string, revoked_at: ?string}
     */
    public function findAnchor(#[SensitiveParameter] string $hash, string $version): array;

    /** Preserve the first revocation time, including on authorized retries. */
    public function revokeAnchor(string $id): void;

    /**
     * Check the anchor is still active and persist the binding, record and tags
     * atomically with respect to concurrent revocation.
     *
     * @param array{id: string, hash: string, keyVersion: string} $token
     * @param array{bytes: string, keyVersion: string, formatVersion: int} $payload
     * @param list<string> $tags
     */
    public function insertWithAnchor(
        string $anchorId,
        #[SensitiveParameter]
        array $token,
        #[SensitiveParameter]
        array $payload,
        #[SensitiveParameter]
        array $tags,
    ): void;
}
