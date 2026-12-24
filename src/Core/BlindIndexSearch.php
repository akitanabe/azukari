<?php

declare(strict_types=1);

namespace Azukari\Core;

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Cryptography\BlindIndex;
use Azukari\Core\Cryptography\BlindIndexKeyProvider;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Record;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\VaultRecordReader;
use Azukari\Core\Storage\BlindIndexStore;
use Azukari\Core\Storage\VaultStore;
use SensitiveParameter;

/** @internal */
final readonly class BlindIndexSearch
{
    private function __construct(
        private Schema $schema,
        private BlindIndexStore $store,
        private BlindIndexKeyProvider $keys,
        private VaultAuthorizer $authorizer,
        private VaultRecordReader $reader,
    ) {}

    public static function configure(
        Schema $schema,
        VaultStore $store,
        VaultKeyProvider $keys,
        VaultAuthorizer $authorizer,
        VaultRecordReader $reader,
    ): ?self {
        if ($schema->blindIndexes === []) {
            return null;
        }
        if (!$store instanceof BlindIndexStore || !$keys instanceof BlindIndexKeyProvider) {
            throw new VaultException();
        }
        return new self($schema, $store, $keys, $authorizer, $reader);
    }

    /**
     * @param array<string, string|null> $values
     * @return list<string>
     */
    public function tags(#[SensitiveParameter] array $values): array
    {
        $key = $this->keys->indexKey();
        $tags = [];
        foreach ($this->schema->blindIndexes as $field) {
            if ($values[$field] === null) {
                continue;
            }
            $tags[] = BlindIndex::tag($key, $this->schema->name, $field, $values[$field]);
        }
        return $tags;
    }

    /** @return list<Record> */
    public function find(AccessContext $context, string $field, #[SensitiveParameter] string $value): array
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
                $matches[] = new Record(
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
