<?php

declare(strict_types=1);

namespace App;

interface VaultAuthorizer
{
    public function authorize(AccessRequest $request): AccessDecision;
}
