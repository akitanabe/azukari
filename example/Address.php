<?php

declare(strict_types=1);

namespace App\Example;

use App\DisclosureValue;

/** An address projection captured for the subject at resolution time. */
final readonly class Address
{
    public function __construct(
        public DisclosureValue $postalCode,
        public DisclosureValue $prefecture,
        public DisclosureValue $city,
        public DisclosureValue $street,
        public DisclosureValue $building,
    ) {}
}
