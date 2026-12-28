<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Cryptography\PayloadContext;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\VaultException;
use SensitiveParameter;
use stdClass;

/**
 * @internal
 * @phpstan-type EncryptedRecord array{id: string, payload: string, key_version: string, format_version: int}
 */
final readonly class VaultRecordReader
{
    public function __construct(
        private Schema $schema,
        private VaultKeyProvider $keys,
        private PayloadCipher $cipher,
    ) {}

    public function referenceKey(): ?string
    {
        return $this->schema->referenceKey;
    }

    /**
     * @param EncryptedRecord $record
     * @param array<string, Disclosure> $permissions
     * @return array<string, DisclosureValue>
     */
    public function readAll(#[SensitiveParameter] array $record, array $permissions): array
    {
        return VaultException::run(fn(): array => $this->schema->disclose($this->decrypt($record), $permissions));
    }

    /**
     * @param EncryptedRecord $record
     * @return array<array-key, mixed>
     */
    public function decrypt(#[SensitiveParameter] array $record): array
    {
        if ($record['format_version'] !== $this->cipher->formatVersion()) {
            throw new VaultException();
        }

        $payloadContext = new PayloadContext(
            $record['id'],
            $this->schema->name,
            $record['format_version'],
            $record['key_version'],
        );
        $plaintext = $this->cipher->decrypt(
            $record['payload'],
            $this->keys->dataKey($record['key_version']),
            $payloadContext->associatedData(),
        );
        $values = json_decode($plaintext, associative: false, flags: JSON_THROW_ON_ERROR);
        if (!$values instanceof stdClass) {
            throw new VaultException();
        }

        return (array) $values;
    }
}
