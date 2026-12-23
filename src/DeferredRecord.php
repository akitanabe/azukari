<?php

declare(strict_types=1);

namespace App;

use SensitiveParameter;

/**
 * A request-scoped encrypted record with permissions established at resolution time.
 *
 * @phpstan-import-type EncryptedRecord from VaultRecordReader
 */
final readonly class DeferredRecord
{
    /**
     * @internal Constructed after Vault has authorized the record.
     *
     * @param EncryptedRecord $record
     * @param array<string, Disclosure> $permissions
     */
    public function __construct(
        #[SensitiveParameter]
        private array $record,
        private array $permissions,
        private VaultRecordReader $reader,
    ) {}

    public function read(string $field): DisclosureValue
    {
        return $this->reader->read($this->record, $this->permissions, $field);
    }

    public function __serialize(): never
    {
        throw new VaultException();
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(#[SensitiveParameter] array $data): never
    {
        throw new VaultException();
    }

    /** @return array{} */
    public function __debugInfo(): array
    {
        return [];
    }
}
