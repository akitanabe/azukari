<?php

declare(strict_types=1);

namespace App;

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

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['value' => '[redacted]'];
    }
}
