<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

use Azukari\Core\Record\Disclosure;

final readonly class AccessDecision
{
    /** @var array<string, Disclosure> */
    public array $fields;

    /** @param array<string, Disclosure> $fields */
    public function __construct(
        public bool $allowed,
        array $fields = [],
    ) {
        // A readonly array can still contain references to mutable policy state.
        $snapshot = [];
        foreach ($fields as $field => $grant) {
            $snapshot[$field] = $grant;
        }
        $this->fields = $snapshot;
    }
}
