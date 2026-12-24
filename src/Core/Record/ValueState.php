<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

enum ValueState
{
    /** The stored key exists, including when its value is null. */
    case Present;
    case Missing;
    /** The field's presence is not disclosed. */
    case Unavailable;
}
