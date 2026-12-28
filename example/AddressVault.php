<?php

declare(strict_types=1);

namespace Azukari\Example;

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Record\Schema;
use Azukari\Core\Storage\VaultStore;
use Azukari\Core\Token;
use Azukari\Core\Vault;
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
            referenceKey: null,
            masks: [
                'postal_code' => static fn(string $value): string => substr($value, offset: 0, length: 3) . '-****',
            ],
        );
    }

    public function resolve(#[SensitiveParameter] Token $token): Address
    {
        return new Address($this->vault->resolve($this->context, $token));
    }
}
