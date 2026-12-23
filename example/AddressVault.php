<?php

declare(strict_types=1);

namespace App\Example;

use App\Core\Authorization\AccessContext;
use App\Core\Authorization\VaultAuthorizer;
use App\Core\Cryptography\PayloadCipher;
use App\Core\Cryptography\VaultKeyProvider;
use App\Core\Record\Schema;
use App\Core\Storage\VaultStore;
use App\Core\Token;
use App\Core\Vault;
use SensitiveParameter;

final readonly class AddressVault
{
    private function __construct(
        private Vault $vault,
        private AccessContext $context,
    ) {}

    /** Bind the address store to the authenticated subject for the current request or job. */
    public static function create(
        VaultStore $store,
        VaultAuthorizer $authorizer,
        VaultKeyProvider $keys,
        AccessContext $context,
        ?PayloadCipher $cipher = null,
    ): self {
        return new self(new Vault($store, self::schema(), $authorizer, $keys, $cipher), $context);
    }

    /** Provides the address schema for configuring a store. */
    public static function schema(): Schema
    {
        return new Schema(
            'address',
            [
                'postal_code' => false,
                'prefecture' => false,
                'city' => false,
                'street' => false,
                'building' => true,
            ],
            [
                'postal_code' => static fn(string $value): string => substr($value, offset: 0, length: 3) . '-****',
            ],
        );
    }

    public function resolve(#[SensitiveParameter] Token $token): Address
    {
        return new Address($this->vault->resolve($this->context, $token));
    }
}
