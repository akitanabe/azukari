<?php

declare(strict_types=1);

namespace App;

enum Operation
{
    case Issue;
    case Resolve;
    case Revoke;
    case Erase;
}
