<?php

declare(strict_types=1);

namespace Azukari\Core\Storage;

use Azukari\Core\VaultException;
use Closure;
use SensitiveParameter;

/**
 * Persists encrypted records for a single registered schema.
 *
 * @phpstan-type StoredRecord array{id: string, revoked_at: ?string, payload: string, key_version: string, format_version: int}
 */
interface VaultStore
{
    public function schemaName(): string;

    /** Reject an active transaction so Vault can manage its own commit boundaries. */
    public function requireOutsideTransaction(): void;

    /**
     * Persist the token and payload atomically.
     *
     * @param array{bytes: string, keyVersion: string, formatVersion: int} $payload
     */
    public function insert(
        string $id,
        #[SensitiveParameter]
        string $tokenHash,
        string $tokenKeyVersion,
        #[SensitiveParameter]
        array $payload,
    ): void;

    /**
     * @return StoredRecord
     * @throws VaultException When the record is missing or invalid.
     */
    public function findRecord(#[SensitiveParameter] string $tokenHash, string $version): array;

    /** Revoke the record within the authorized lookup transaction, preserving any earlier revocation. */
    public function revoke(string $id): void;

    /** Erase the token and payload within the authorized lookup transaction. */
    public function erase(string $id): void;

    /** Commit an attempt against the data key's usage limit independently of record insertion. */
    public function reserveEncryptionAttempt(string $keyVersion): void;

    /**
     * Run the callback once and roll back its writes if it throws.
     *
     * @param Closure(): void $write
     */
    public function transaction(Closure $write): void;
}
