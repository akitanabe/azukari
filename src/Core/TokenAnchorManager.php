<?php

declare(strict_types=1);

namespace Azukari\Core;

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\TokenAnchorAccessRequest;
use Azukari\Core\Authorization\TokenAnchorAuthorizer;
use Azukari\Core\Authorization\TokenAnchorOperation;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Storage\TokenAnchorStore;
use SensitiveParameter;

/** Writers in one domain need the same token key and version to look up a shared anchor. */
final readonly class TokenAnchorManager
{
    public function __construct(
        private TokenAnchorStore $store,
        private TokenAnchorAuthorizer $authorizer,
        private VaultKeyProvider $keys,
    ) {}

    public function create(AccessContext $context): TokenAnchor
    {
        return VaultException::run(function () use ($context): TokenAnchor {
            $this->store->requireOutsideTransaction();
            $this->authorize($context, TokenAnchorOperation::Create, null);
            $anchor = new TokenAnchor(bin2hex(random_bytes(32)));
            $version = $this->keys->activeTokenKeyVersion();
            $hash = $anchor->lookupHash($this->keys->tokenKey($version));
            $this->store->insertAnchor(bin2hex(random_bytes(16)), $hash, $version);

            return $anchor;
        });
    }

    /** Revocation blocks new reads while preserving each record for individually authorized erasure. */
    public function revoke(AccessContext $context, #[SensitiveParameter] TokenAnchor $anchor): void
    {
        VaultException::run(function () use ($context, $anchor): void {
            $this->store->requireOutsideTransaction();
            $this->store->transaction(function () use ($context, $anchor): void {
                $version = $this->keys->activeTokenKeyVersion();
                $hash = $anchor->lookupHash($this->keys->tokenKey($version));
                $id = $this->store->findAnchor($hash, $version)['id'];
                // Skipping authorization for an already revoked anchor would reveal its status.
                $this->authorize($context, TokenAnchorOperation::Revoke, $id);
                $this->store->revokeAnchor($id);
            });
        });
    }

    private function authorize(AccessContext $context, TokenAnchorOperation $operation, ?string $id): void
    {
        if (!$this->authorizer->authorizeAnchor(new TokenAnchorAccessRequest($context, $operation, $id, null))) {
            throw new VaultException();
        }
    }
}
