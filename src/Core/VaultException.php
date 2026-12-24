<?php

declare(strict_types=1);

namespace Azukari\Core;

use Closure;
use RuntimeException;
use Throwable;

final class VaultException extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('The vault operation could not be completed.');
    }

    /**
     * @internal Keep sensitive failure details inside the Vault boundary.
     * @template T
     * @param Closure(): T $operation
     * @return T
     */
    public static function run(Closure $operation): mixed
    {
        try {
            return $operation();
        } catch (Throwable) {
            throw new self();
        }
    }
}
