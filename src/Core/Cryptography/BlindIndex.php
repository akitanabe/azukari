<?php

declare(strict_types=1);

namespace Azukari\Core\Cryptography;

use Azukari\Core\Record\Schema;
use Azukari\Core\VaultException;
use SensitiveParameter;

/** @internal */
final class BlindIndex
{
    /**
     * @param array<string, string|null> $values
     * @return list<string>
     */
    public static function tags(
        #[SensitiveParameter]
        string $key,
        Schema $schema,
        #[SensitiveParameter]
        array $values,
    ): array {
        $tags = [];
        foreach ($schema->blindIndexes as $field) {
            if ($values[$field] === null) {
                continue;
            }
            $tags[] = self::tag($key, $schema->name, $field, $values[$field]);
        }

        return $tags;
    }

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
