<?php

declare(strict_types=1);

namespace App\Core\Record;

enum Disclosure
{
    case Full;
    case Masked;
    case Denied;
}
