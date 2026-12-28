<?php

declare(strict_types=1);

namespace Azukari\Core;

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Cryptography\BlindIndex;
use Azukari\Core\Cryptography\BlindIndexKeyProvider;
use Azukari\Core\Cryptography\OpenSslPayloadCipher;
use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\ProtectedRecord;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\VaultRecordReader;
use Azukari\Core\Storage\BlindIndexStore;
use SensitiveParameter;

/**
 * Uses the indexed schema, store, keys and payload format configured on the writer.
 * Callers must obtain the access context from trusted authentication.
 */
final readonly class VaultSearch
{
    private VaultRecordReader $reader;

    public function __construct(
        private BlindIndexStore $store,
        private Schema $schema,
        private VaultAuthorizer $authorizer,
        private BlindIndexKeyProvider $keys,
        ?PayloadCipher $cipher = null,
    ) {
        if ($store->schemaName() !== $schema->name || $schema->blindIndexes === []) {
            throw new VaultException();
        }

        $this->reader = new VaultRecordReader($schema, $keys, $cipher ?? new OpenSslPayloadCipher());
    }

    /**
     * Search one indexed string field by byte equality. Null and absent values never match.
     * Search requires Full for the field at schema and row level. Resolve controls disclosure.
     * @return list<ProtectedRecord> Authorized matches in internal ID order.
     */
    public function searchExact(AccessContext $context, string $field, #[SensitiveParameter] string $value): array
    {
        return VaultException::run(function () use ($context, $field, $value): array {
            $this->store->requireOutsideTransaction();

            return $this->find($context, $field, $value);
        });
    }

    /** @return list<ProtectedRecord> */
    private function find(AccessContext $context, string $field, #[SensitiveParameter] string $value): array
    {
        if (!in_array($field, $this->schema->blindIndexes, strict: true) || !$this->canSearch($context, $field, null)) {
            throw new VaultException();
        }
        $tag = BlindIndex::tag($this->keys->indexKey(), $this->schema->name, $field, $value);
        $matches = [];
        foreach ($this->store->candidates($tag) as $row) {
            if ($row['revoked_at'] !== null || !$this->canSearch($context, $field, $row['id'])) {
                continue;
            }
            $decision = $this->authorizer->authorize(
                new AccessRequest(
                    $context,
                    Operation::Resolve,
                    $this->schema->name,
                    $row['id'],
                    $this->schema->fields(),
                ),
            );
            if (!$decision->allowed) {
                continue;
            }
            $values = $this->reader->decrypt($row);
            if (($values[$field] ?? null) === $value) {
                $matches[] = new ProtectedRecord(
                    $row,
                    $decision->fields,
                    $this->reader,
                    $this->schema->disclose($values, $decision->fields),
                );
            }
        }

        return $matches;
    }

    private function canSearch(AccessContext $context, string $field, ?string $id): bool
    {
        $decision = $this->authorizer->authorize(
            new AccessRequest($context, Operation::Search, $this->schema->name, $id, [$field]),
        );

        return $decision->allowed && ($decision->fields[$field] ?? null) === Disclosure::Full;
    }
}
