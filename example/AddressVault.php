<?php

declare(strict_types=1);

namespace App\Example;

use App\AccessContext;
use App\Token;
use App\Vault;
use SensitiveParameter;

final readonly class AddressVault
{
    /** @param Vault $vault A Core instance configured with the address schema. */
    public function __construct(
        private Vault $vault,
    ) {}

    public function resolve(AccessContext $context, #[SensitiveParameter] Token $token): Address
    {
        return new Address($this->vault->resolve($context, $token));
    }
}
