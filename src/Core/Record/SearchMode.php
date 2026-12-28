<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

use SensitiveParameter;

/** @internal */
enum SearchMode
{
    case Exact;
    case Prefix;
    case Suffix;

    public function matches(#[SensitiveParameter] mixed $stored, #[SensitiveParameter] string $query): bool
    {
        if (!is_string($stored)) {
            return false;
        }

        return match ($this) {
            self::Exact => $stored === $query,
            self::Prefix => str_starts_with($stored, $query),
            self::Suffix => str_ends_with($stored, $query),
        };
    }
}
