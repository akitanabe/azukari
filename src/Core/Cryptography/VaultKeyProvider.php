<?php

declare(strict_types=1);

namespace Azukari\Core\Cryptography;

/**
 * Supply distinct 32-byte keys from outside the Vault database.
 * Each version must continue to identify the same key while its data is in use.
 * Use each data key with a single version and database. After restoring or
 * cloning that database, use a fresh data key for writes and retain old keys for reads.
 * The initial lookup path uses a single active Token key version.
 */
interface VaultKeyProvider
{
    public function activeTokenKeyVersion(): string;

    public function tokenKey(string $version): string;

    public function activeDataKeyVersion(): string;

    public function dataKey(string $version): string;
}
