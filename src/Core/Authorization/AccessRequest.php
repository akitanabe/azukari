<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

final readonly class AccessRequest
{
    /** @param list<string> $fields */
    public function __construct(
        public AccessContext $context,
        public Operation $operation,
        public string $schema,
        public ?string $vaultId,
        public array $fields,
    ) {}
}
