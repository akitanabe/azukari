<?php

declare(strict_types=1);

namespace Azukari\Core;

use SensitiveParameter;

final readonly class Token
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

        return hash_hmac('sha256', pack('H*', $this->value), $key);
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['value' => '[redacted]'];
    }
}
