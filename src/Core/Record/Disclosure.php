<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

enum Disclosure
{
    case Full;
    case Masked;
    case Denied;
}
