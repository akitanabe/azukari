<?php

declare(strict_types=1);

namespace Azukari\Core;

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Cryptography\OpenSslPayloadCipher;
use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Cryptography\PayloadContext;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Record\Record;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\VaultRecordReader;
use Azukari\Core\Storage\BatchVaultStore;
use Azukari\Core\Storage\BlindIndexStore;
use Azukari\Core\Storage\VaultStore;
use SensitiveParameter;

/**
 * Uses a store configured for the same registered schema.
 * Indexed schemas require BlindIndexStore and BlindIndexKeyProvider on every writer.
 * Only records issued with the configured indexes and key are searchable.
 * Uses one configured payload format for both writing and reading.
 * Callers must leave transaction management to Vault.
 * Callers must obtain the access context from trusted authentication.
 *
 * @phpstan-import-type StoredRecord from VaultStore
 */
final readonly class Vault
{
    private VaultRecordReader $reader;
    private PayloadCipher $cipher;
    private ?BlindIndexSearch $search;

    public function __construct(
        private VaultStore $store,
        private Schema $schema,
        private VaultAuthorizer $authorizer,
        private VaultKeyProvider $keys,
        ?PayloadCipher $cipher = null,
    ) {
        if ($store->schemaName() !== $schema->name) {
            throw new VaultException();
        }

        $this->cipher = $cipher ?? new OpenSslPayloadCipher();
        $this->reader = new VaultRecordReader($schema, $keys, $this->cipher);
        $this->search = BlindIndexSearch::configure($schema, $store, $keys, $authorizer, $this->reader);
    }

    /**
     * Issue an immutable record after checking permission to write the schema.
     *
     * @param array<string, mixed> $value
     */
    public function issue(AccessContext $context, #[SensitiveParameter] array $value): Token
    {
        return VaultException::run(function () use ($context, $value): Token {
            $this->store->requireOutsideTransaction();
            $this->authorize($context, Operation::Issue, null);
            $values = $this->schema->normalize($value);
            $plaintext = json_encode($values, JSON_THROW_ON_ERROR);
            $token = new Token(bin2hex(random_bytes(32)));
            $id = bin2hex(random_bytes(16));
            $tokenKeyVersion = $this->keys->activeTokenKeyVersion();
            $tokenHash = $token->lookupHash($this->keys->tokenKey($tokenKeyVersion));
            $keyVersion = $this->keys->activeDataKeyVersion();
            $key = $this->keys->dataKey($keyVersion);
            $formatVersion = $this->cipher->formatVersion();
            $payloadContext = new PayloadContext($id, $this->schema->name, $formatVersion, $keyVersion);
            $this->store->reserveEncryptionAttempt($keyVersion);
            $payload = $this->cipher->encrypt($plaintext, $key, $payloadContext->associatedData());

            $encrypted = [
                'bytes' => $payload,
                'keyVersion' => $keyVersion,
                'formatVersion' => $formatVersion,
            ];
            if ($this->search !== null && $this->store instanceof BlindIndexStore) {
                $this->store->insert($id, $tokenHash, $tokenKeyVersion, $encrypted, $this->search->tags($values));
                return $token;
            }

            $this->store->insert($id, $tokenHash, $tokenKeyVersion, $encrypted);
            return $token;
        });
    }

    /**
     * Check the token and authorization now, and defer decryption to a field read.
     * The reader applies the permissions captured here. Keep it within the current request.
     */
    public function resolve(AccessContext $context, #[SensitiveParameter] Token $token): Record
    {
        return VaultException::run(function () use ($context, $token): Record {
            $this->store->requireOutsideTransaction();

            return $this->authorizeRecord($context, $this->findRecord($token));
        });
    }

    /**
     * Resolve each token with the same authorization and deferred decryption as resolve().
     * Preserve input order and duplicates. A missing, revoked, or denied record fails the whole call.
     *
     * @param list<Token> $tokens
     * @return list<Record>
     */
    public function resolveMany(AccessContext $context, #[SensitiveParameter] array $tokens): array
    {
        return VaultException::run(function () use ($context, $tokens): array {
            $this->store->requireOutsideTransaction();
            if ($tokens === []) {
                return [];
            }

            $version = $this->keys->activeTokenKeyVersion();
            $key = $this->keys->tokenKey($version);
            $hashes = array_map(static fn(#[SensitiveParameter] Token $token): string => $token->lookupHash(
                $key,
            ), $tokens);
            $storedRecords = $this->store instanceof BatchVaultStore
                ? $this->store->findRecords(array_values(array_unique($hashes)), $version)
                : null;

            $records = [];
            foreach ($hashes as $hash) {
                $record = $storedRecords === null
                    ? $this->store->findRecord($hash, $version)
                    : $storedRecords[$hash] ?? throw new VaultException();
                $records[] = $this->authorizeRecord($context, $record);
            }

            return $records;
        });
    }

    /**
     * Search one indexed string field by byte equality. Null and absent values never match.
     * Search requires Full for the field at schema and row level. Resolve controls disclosure.
     * @return list<Record> Authorized matches in internal ID order.
     */
    public function searchExact(AccessContext $context, string $field, #[SensitiveParameter] string $value): array
    {
        return VaultException::run(function () use ($context, $field, $value): array {
            $this->store->requireOutsideTransaction();
            return $this->search?->find($context, $field, $value) ?? throw new VaultException();
        });
    }

    /** Repeated revocation of an existing record still requires authorization. */
    public function revoke(AccessContext $context, #[SensitiveParameter] Token $token): void
    {
        VaultException::run(function () use ($context, $token): void {
            $this->store->requireOutsideTransaction();
            $this->store->transaction(function () use ($context, $token): void {
                $id = $this->findRecord($token)['id'];
                $this->authorize($context, Operation::Revoke, $id);
                $this->store->revoke($id);
            });
        });
    }

    /** Erase the record from the active database, including an already revoked record. */
    public function erase(AccessContext $context, #[SensitiveParameter] Token $token): void
    {
        VaultException::run(function () use ($context, $token): void {
            $this->store->requireOutsideTransaction();
            $this->store->transaction(function () use ($context, $token): void {
                $id = $this->findRecord($token)['id'];
                $this->authorize($context, Operation::Erase, $id);
                $this->store->erase($id);
            });
        });
    }

    /**
     * @return StoredRecord
     */
    private function findRecord(#[SensitiveParameter] Token $token): array
    {
        $version = $this->keys->activeTokenKeyVersion();
        return $this->store->findRecord($token->lookupHash($this->keys->tokenKey($version)), $version);
    }

    /** @param StoredRecord $record */
    private function authorizeRecord(AccessContext $context, #[SensitiveParameter] array $record): Record
    {
        if ($record['revoked_at'] !== null) {
            throw new VaultException();
        }
        $decision = $this->authorize($context, Operation::Resolve, $record['id']);

        return new Record($record, $decision->fields, $this->reader);
    }

    private function authorize(AccessContext $context, Operation $operation, ?string $id): AccessDecision
    {
        $decision = $this->authorizer->authorize(
            new AccessRequest($context, $operation, $this->schema->name, $id, $this->schema->fields()),
        );
        if (!$decision->allowed) {
            throw new VaultException();
        }

        return $decision;
    }
}
