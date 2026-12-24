<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

use Azukari\Core\VaultException;
use SensitiveParameter;

/**
 * A request-scoped encrypted record that retains the authorized field values after the first read.
 *
 * @phpstan-import-type EncryptedRecord from VaultRecordReader
 */
final class Record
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
