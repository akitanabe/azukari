<?php

declare(strict_types=1);

namespace Azukari\Core\Cryptography;

interface BlindIndexKeyProvider extends VaultKeyProvider
{
    /** Supply a stable, independent 32-byte key. Changing it requires rebuilding all tags. */
    public function indexKey(): string;
}
