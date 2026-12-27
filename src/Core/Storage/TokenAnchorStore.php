<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use SensitiveParameter;

/**
 * Relying on TokenAnchorAuthorizer would let readers without one bypass revocation.
 * Check bindings in the record's snapshot. Reject dangling references, report
 * effective revocation on lookup and exclude revoked records from search.
 */
interface TokenAnchorStore extends VaultStore
{
    /** Reusing an ID could restore access through a dangling reference. */
    public function insertAnchor(string $id, #[SensitiveParameter] string $hash, string $version): void;

    /**
     * Fail on a miss. Revoked anchors must remain addressable so retries can be authorized.
     *
     * @return array{id: string, revoked_at: ?string}
     */
    public function findAnchor(#[SensitiveParameter] string $hash, string $version): array;

    /** Preserve the first timestamp so retries cannot change when access ended. */
    public function revokeAnchor(string $id): void;

    /**
     * Revocation can commit after authorization. Check that the anchor is still
     * active in the same atomic operation that writes the binding, record and tags.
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
