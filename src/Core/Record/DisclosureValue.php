<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

final readonly class DisclosureValue
{
    /** @internal Constructed by Vault from the authorized projection. */
    public function __construct(
        public Disclosure $disclosure,
        public ValueState $state,
        public ?string $value = null,
    ) {}
}
