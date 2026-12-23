<?php

declare(strict_types=1);

namespace App;

use SensitiveParameter;
use Throwable;

/**
 * @internal
 * @phpstan-type EncryptedRecord array{id: string, payload: string, key_version: string, format_version: int}
 */
final readonly class VaultRecordReader
{
    public function __construct(
        private Schema $schema,
        private VaultKeyProvider $keys,
    ) {}

    /**
     * @param EncryptedRecord $record
     * @param array<string, Disclosure> $permissions
     */
    public function read(#[SensitiveParameter] array $record, array $permissions, string $field): DisclosureValue
    {
        try {
            if ($record['format_version'] !== PayloadCipher::FORMAT_VERSION) {
                throw new VaultException();
            }

            $plaintext = PayloadCipher::decrypt(
                $record['payload'],
                $this->keys->dataKey($record['key_version']),
                PayloadCipher::associatedData($record['id'], $this->schema->name, $record['key_version']),
            );
            $values = $this->schema->normalize(json_decode($plaintext, associative: true, flags: JSON_THROW_ON_ERROR));
            $selected = array_intersect_key($values, [$field => true]);

            return $this->schema->disclose($selected, $permissions)[$field] ?? throw new VaultException();
        } catch (Throwable) {
            throw new VaultException();
        }
    }
}
