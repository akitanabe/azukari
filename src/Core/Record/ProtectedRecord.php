<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

use Azukari\Core\VaultException;
use SensitiveParameter;

/**
 * The confidential fields of a business record, with permissions captured for the current request.
 *
 * @phpstan-import-type EncryptedRecord from VaultRecordReader
 */
final class ProtectedRecord
{
    /**
     * @internal Constructed after Vault has authorized the record.
     *
     * @param EncryptedRecord $record
     * @param array<string, Disclosure> $permissions
     * @param array<string, DisclosureValue>|null $disclosed
     */
    public function __construct(
        #[SensitiveParameter]
        private readonly array $record,
        private readonly array $permissions,
        private readonly VaultRecordReader $reader,
        #[SensitiveParameter]
        private ?array $disclosed = null,
    ) {}

    /** Returns null only when the schema has no reference key. The field may still be masked or denied. */
    public function reference(): ?DisclosureValue
    {
        $field = $this->reader->referenceKey();

        return $field === null ? null : $this->read($field);
    }

    public function read(string $field): DisclosureValue
    {
        $this->disclosed ??= $this->reader->readAll($this->record, $this->permissions);

        return $this->disclosed[$field] ?? throw new VaultException();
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
