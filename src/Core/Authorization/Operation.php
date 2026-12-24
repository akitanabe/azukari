<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

enum Operation
{
    case Issue;
    case Resolve;
    /** Grant Full on the requested field for discovery (null ID) and each searchable record. */
    case Search;
    case Revoke;
    case Erase;
}
