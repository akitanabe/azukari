<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

/** Grant each anchor operation explicitly, independently of record permissions. */
interface TokenAnchorAuthorizer
{
    public function authorizeAnchor(TokenAnchorAccessRequest $request): bool;
}
