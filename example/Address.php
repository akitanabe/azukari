<?php

declare(strict_types=1);

namespace Azukari\Example;

use Azukari\Core\Record\DisclosureValue;
use Azukari\Core\Record\ProtectedRecord;

/** A request-scoped address whose property reads may throw a VaultException. */
final class Address
{
    public DisclosureValue $postalCode {
        get => $this->record->read('postal_code');
    }

    public DisclosureValue $prefecture {
        get => $this->record->read('prefecture');
    }

    public DisclosureValue $city {
        get => $this->record->read('city');
    }

    public DisclosureValue $street {
        get => $this->record->read('street');
    }

    public DisclosureValue $building {
        get => $this->record->read('building');
    }

    public function __construct(
        private readonly ProtectedRecord $record,
    ) {}
}
