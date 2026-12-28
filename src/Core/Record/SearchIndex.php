<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

use Azukari\Core\VaultException;

/** An index for one field and search mode. Affix lengths count UTF-8 code points, longest first. */
final readonly class SearchIndex
{
    /** @param list<positive-int> $lengths */
    private function __construct(
        public string $field,
        public SearchMode $mode,
        public array $lengths,
    ) {}

    public static function exact(string $field): self
    {
        return new self($field, SearchMode::Exact, []);
    }

    /** @param non-empty-list<positive-int> $lengths */
    public static function prefix(string $field, array $lengths): self
    {
        return new self($field, SearchMode::Prefix, self::validateLengths($lengths));
    }

    /** @param non-empty-list<positive-int> $lengths */
    public static function suffix(string $field, array $lengths): self
    {
        return new self($field, SearchMode::Suffix, self::validateLengths($lengths));
    }

    /**
     * @param array<array-key, mixed> $lengths
     * @return non-empty-list<positive-int>
     */
    private static function validateLengths(array $lengths): array
    {
        if (!array_is_list($lengths) || $lengths === []) {
            throw new VaultException();
        }

        $unique = [];
        foreach ($lengths as $length) {
            if (!is_int($length) || $length <= 0 || array_key_exists($length, $unique)) {
                throw new VaultException();
            }
            $unique[$length] = $length;
        }
        rsort($unique);
        return $unique;
    }
}
