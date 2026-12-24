<?php

declare(strict_types=1);

namespace Azukari\Core\Cryptography;

use Azukari\Core\VaultException;
use SensitiveParameter;

/** @internal */
final class BlindIndex
{
    public static function tag(
        #[SensitiveParameter]
        string $key,
        string $schema,
        string $field,
        #[SensitiveParameter]
        string $value,
    ): string {
        if (strlen($key) !== 32) {
            throw new VaultException();
        }

        return hash_hmac('sha256', json_encode([$schema, $field, $value], JSON_THROW_ON_ERROR), $key);
    }
}
