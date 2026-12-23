<?php

declare(strict_types=1);

namespace App\Core\Authorization;

/** The caller supplies a subject ID obtained from trusted authentication. */
final readonly class AccessContext
{
    public function __construct(
        public string $subjectId,
    ) {}
}
