<?php

declare(strict_types=1);

namespace App;

final readonly class AccessDecision
{
    /** @param array<string, Disclosure> $fields */
    public function __construct(
        public bool $allowed,
        public array $fields = [],
    ) {}
}
