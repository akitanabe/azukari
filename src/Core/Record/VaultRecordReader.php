<?php

declare(strict_types=1);

namespace App\Core\Record;

use App\Core\Cryptography\PayloadCipher;
use App\Core\Cryptography\VaultKeyProvider;
use App\Core\VaultException;
use SensitiveParameter;
use stdClass;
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
     * @return array<string, DisclosureValue>
     */
    public function readAll(#[SensitiveParameter] array $record, array $permissions): array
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
            $values = json_decode($plaintext, associative: false, flags: JSON_THROW_ON_ERROR);
            if (!$values instanceof stdClass) {
                throw new VaultException();
            }

            return $this->schema->disclose((array) $values, $permissions);
        } catch (Throwable) {
            throw new VaultException();
        }
    }
}
