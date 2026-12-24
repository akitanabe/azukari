<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

interface VaultAuthorizer
{
    public function authorize(AccessRequest $request): AccessDecision;
}
