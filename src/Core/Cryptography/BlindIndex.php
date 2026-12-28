<?php

declare(strict_types=1);

namespace Azukari\Core\Cryptography;

use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Record\SearchMode;
use Azukari\Core\VaultException;
use Generator;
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
        foreach ($schema->blindIndexes as $index) {
            $value = $values[$index->field];
            if ($value === null) {
                continue;
            }
            foreach (self::fieldTags($key, $schema->name, $index, $value) as $tag) {
                $tags[] = $tag;
            }
        }

        return $tags;
    }

    public static function lookup(
        #[SensitiveParameter]
        string $key,
        string $schema,
        SearchIndex $index,
        #[SensitiveParameter]
        string $query,
    ): string {
        $tags = self::fieldTags($key, $schema, $index, $query);
        if (!$tags->valid()) {
            throw new VaultException();
        }

        return $tags->current();
    }

    /** @return Generator<int, string> Longest usable tag first, so lookup computes only one HMAC. */
    private static function fieldTags(
        #[SensitiveParameter]
        string $key,
        string $schema,
        SearchIndex $index,
        #[SensitiveParameter]
        string $value,
    ): Generator {
        if ($index->mode === SearchMode::Exact) {
            yield self::tag($key, $schema, $index->field, $value);
            return;
        }

        // A valid slice could hide malformed bytes in the rest of the query.
        if (!mb_check_encoding($value, encoding: 'UTF-8')) {
            throw new VaultException();
        }
        $size = mb_strlen($value, encoding: 'UTF-8');
        foreach ($index->lengths as $length) {
            if ($length > $size) {
                continue;
            }
            $start = $index->mode === SearchMode::Prefix ? 0 : -$length;
            $part = mb_substr($value, $start, $length, encoding: 'UTF-8');
            yield self::digest($key, [$schema, $index->field, $index->mode->name, $part]);
        }
    }

    public static function tag(
        #[SensitiveParameter]
        string $key,
        string $schema,
        string $field,
        #[SensitiveParameter]
        string $value,
    ): string {
        // Changing the exact tag format would make existing indexed records undiscoverable.
        return self::digest($key, [$schema, $field, $value]);
    }

    /** @param list<string> $parts */
    private static function digest(#[SensitiveParameter] string $key, #[SensitiveParameter] array $parts): string
    {
        if (strlen($key) !== 32) {
            throw new VaultException();
        }

        return hash_hmac('sha256', json_encode($parts, JSON_THROW_ON_ERROR), $key);
    }
}
