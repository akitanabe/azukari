<?php

declare(strict_types=1);

namespace App\Core\Authorization;

interface VaultAuthorizer
{
    public function authorize(AccessRequest $request): AccessDecision;
}
