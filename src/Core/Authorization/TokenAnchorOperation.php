<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

enum TokenAnchorOperation
{
    case Create;
    case Add;
    case Revoke;
}
