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
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Record\SearchMode;
use Azukari\Core\Record\VaultRecordReader;
use Azukari\Core\Storage\BlindIndexStore;
use Azukari\Core\Storage\VaultStore;
use Generator;
use SensitiveParameter;
use Throwable;

/**
 * Uses the indexed schema, store, keys and payload format configured on the writer.
 * Callers must obtain the access context from trusted authentication.
 * Iteration checks schema and row Search grants (Full) and applies Resolve for disclosure.
 * A later VaultException ends the stream without invalidating earlier results.
 *
 * @phpstan-import-type StoredRecord from VaultStore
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

    /** @return Generator<int, ProtectedRecord> Byte-exact matches in internal ID order. */
    public function searchExact(AccessContext $context, string $field, #[SensitiveParameter] string $value): Generator
    {
        return $this->search($context, $field, SearchMode::Exact, $value);
    }

    /** @return Generator<int, ProtectedRecord> Prefix matches in internal ID order. */
    public function searchPrefix(AccessContext $context, string $field, #[SensitiveParameter] string $value): Generator
    {
        return $this->search($context, $field, SearchMode::Prefix, $value);
    }

    /** @return Generator<int, ProtectedRecord> Suffix matches in internal ID order. */
    public function searchSuffix(AccessContext $context, string $field, #[SensitiveParameter] string $value): Generator
    {
        return $this->search($context, $field, SearchMode::Suffix, $value);
    }

    /** @return Generator<int, ProtectedRecord> */
    private function search(
        AccessContext $context,
        string $field,
        SearchMode $mode,
        #[SensitiveParameter]
        string $value,
    ): Generator {
        // Wrapping generator creation alone would leak failures raised during iteration.
        try {
            $this->store->requireOutsideTransaction();
            $index = $this->schema->indexFor($field, $mode);
            if (!$this->canSearch($context, $field, null)) {
                throw new VaultException();
            }
            $tag = BlindIndex::lookup($this->keys->indexKey(), $this->schema->name, $index, $value);
            foreach ($this->store->candidates($tag) as $row) {
                if ($row['revoked_at'] !== null || !$this->canSearch($context, $field, $row['id'])) {
                    continue;
                }
                $match = $this->matchRecord($context, $index, $value, $row);
                if ($match !== null) {
                    yield $match;
                }
            }
        } catch (Throwable) {
            throw new VaultException();
        }
    }

    /** @param StoredRecord $row */
    private function matchRecord(
        AccessContext $context,
        SearchIndex $index,
        #[SensitiveParameter]
        string $query,
        #[SensitiveParameter]
        array $row,
    ): ?ProtectedRecord {
        $decision = $this->authorizer->authorize(
            new AccessRequest($context, Operation::Resolve, $this->schema->name, $row['id'], $this->schema->fields()),
        );
        if (!$decision->allowed) {
            return null;
        }
        $values = $this->reader->decrypt($row);
        if (!$index->mode->matches($values[$index->field] ?? null, $query)) {
            return null;
        }

        return new ProtectedRecord(
            $row,
            $decision->fields,
            $this->reader,
            $this->schema->disclose($values, $decision->fields),
        );
    }

    private function canSearch(AccessContext $context, string $field, ?string $id): bool
    {
        $decision = $this->authorizer->authorize(
            new AccessRequest($context, Operation::Search, $this->schema->name, $id, [$field]),
        );

        return $decision->allowed && ($decision->fields[$field] ?? null) === Disclosure::Full;
    }
}
