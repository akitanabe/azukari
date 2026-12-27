<?php

declare(strict_types=1);

namespace Azukari\Core;

use SensitiveParameter;

final readonly class TokenAnchor
{
    public function __construct(
        #[SensitiveParameter]
        public string $value,
    ) {
        if (preg_match('/\A[0-9a-f]{64}\z/', $value) !== 1) {
            throw new VaultException();
        }
    }

    /** @internal */
    public function lookupHash(#[SensitiveParameter] string $key): string
    {
        if (strlen($key) !== 32) {
            throw new VaultException();
        }

        // Tokens share this key. Without the prefix, identical handles would have identical lookup hashes.
        return hash_hmac('sha256', "Azukari.TokenAnchor\0" . pack('H*', $this->value), $key);
    }

    /** @return array<never, never> */
    public function __debugInfo(): array
    {
        return [];
    }
}
