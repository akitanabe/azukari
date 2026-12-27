<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

/** Create has no target. Only Add names a schema because Revoke spans all bound schemas. */
final readonly class TokenAnchorAccessRequest
{
    public function __construct(
        public AccessContext $context,
        public TokenAnchorOperation $operation,
        public ?string $anchorId,
        public ?string $schema,
    ) {}
}
