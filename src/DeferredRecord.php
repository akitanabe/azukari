<?php

declare(strict_types=1);

namespace App;

use Closure;

/** A request-scoped reader for an encrypted record. */
final readonly class DeferredRecord
{
    /** @param Closure(string): DisclosureValue $read */
    public function __construct(
        private Closure $read,
    ) {}

    public function read(string $field): DisclosureValue
    {
        return ($this->read)($field);
    }

    /** @return array{} */
    public function __debugInfo(): array
    {
        return [];
    }
}
