<?php

declare(strict_types=1);

namespace App\Core;

use RuntimeException;

final class VaultException extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('The vault operation could not be completed.');
    }
}
