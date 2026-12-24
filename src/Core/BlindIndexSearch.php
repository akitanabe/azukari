<?php

declare(strict_types=1);

namespace App\Core;

use App\Core\Authorization\AccessContext;
use App\Core\Authorization\AccessRequest;
use App\Core\Authorization\Operation;
use App\Core\Authorization\VaultAuthorizer;
use App\Core\Cryptography\BlindIndex;
use App\Core\Cryptography\BlindIndexKeyProvider;
use App\Core\Cryptography\VaultKeyProvider;
use App\Core\Record\Disclosure;
use App\Core\Record\Record;
use App\Core\Record\Schema;
use App\Core\Record\VaultRecordReader;
use App\Core\Storage\BlindIndexStore;
use App\Core\Storage\VaultStore;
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
