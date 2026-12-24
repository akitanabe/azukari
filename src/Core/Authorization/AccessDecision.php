<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

use Azukari\Core\Record\Disclosure;

final readonly class AccessDecision
{
    /** @param array<string, Disclosure> $fields */
    public function __construct(
        public bool $allowed,
        public array $fields = [],
    ) {}
}
