<?php

declare(strict_types=1);

namespace Azukari\Core\Cryptography;

/** @internal */
final readonly class PayloadContext
{
    public function __construct(
        private string $id,
        private string $schema,
        private int $formatVersion,
        private string $keyVersion,
    ) {}

    public function associatedData(): string
    {
        return json_encode([
            'payload',
            $this->id,
            $this->schema,
            $this->formatVersion,
            $this->keyVersion,
        ], JSON_THROW_ON_ERROR);
    }
}
