<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

/** Permission to issue records says nothing about which anchors the writer may use. */
interface TokenAnchorAuthorizer
{
    public function authorizeAnchor(TokenAnchorAccessRequest $request): bool;
}
