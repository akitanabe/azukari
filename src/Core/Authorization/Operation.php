<?php

declare(strict_types=1);

namespace App\Core\Authorization;

enum Operation
{
    case Issue;
    case Resolve;
    case Revoke;
    case Erase;
}
