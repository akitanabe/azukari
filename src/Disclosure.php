<?php

declare(strict_types=1);

namespace App;

enum Disclosure
{
    case Full;
    case Masked;
    case Denied;
}
