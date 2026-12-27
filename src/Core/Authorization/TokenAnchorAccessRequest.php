<?php

declare(strict_types=1);

namespace Azukari\Core\Authorization;

/** Create has no target. Add identifies both the anchor and destination schema. */
final readonly class TokenAnchorAccessRequest
{
    public function __construct(
        public AccessContext $context,
        public TokenAnchorOperation $operation,
        public ?string $anchorId,
        public ?string $schema,
    ) {}
}
