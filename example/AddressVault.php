<?php

declare(strict_types=1);

namespace App\Example;

use App\AccessContext;
use App\Token;
use App\Vault;
use App\VaultException;
use SensitiveParameter;

final readonly class AddressVault
{
    /** @param Vault $vault A Core instance configured with the address schema. */
    public function __construct(
        private Vault $vault,
    ) {}

    public function resolve(AccessContext $context, #[SensitiveParameter] Token $token): Address
    {
        $fields = $this->vault->resolve($context, $token);

        return new Address(
            postalCode: $fields['postal_code'] ?? throw new VaultException(),
            prefecture: $fields['prefecture'] ?? throw new VaultException(),
            city: $fields['city'] ?? throw new VaultException(),
            street: $fields['street'] ?? throw new VaultException(),
            building: $fields['building'] ?? throw new VaultException(),
        );
    }
}
