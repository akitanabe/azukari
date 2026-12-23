<?php

declare(strict_types=1);

namespace App\Core\Authorization;

use App\Core\Record\Disclosure;

final readonly class AccessDecision
{
    /** @param array<string, Disclosure> $fields */
    public function __construct(
        public bool $allowed,
        public array $fields = [],
    ) {}
}
