<?php

declare(strict_types=1);

namespace App\Core;

use App\Core\Authorization\AccessContext;
use App\Core\Authorization\AccessDecision;
use App\Core\Authorization\AccessRequest;
use App\Core\Authorization\Operation;
use App\Core\Authorization\VaultAuthorizer;
use App\Core\Cryptography\OpenSslPayloadCipher;
use App\Core\Cryptography\PayloadCipher;
use App\Core\Cryptography\PayloadContext;
use App\Core\Cryptography\VaultKeyProvider;
use App\Core\Record\Record;
use App\Core\Record\Schema;
use App\Core\Record\VaultRecordReader;
use App\Core\Storage\VaultStore;
use Closure;
use SensitiveParameter;
use Throwable;

/**
 * Uses a store configured for the same registered schema.
 * Uses one configured payload format for both writing and reading.
 * Callers must leave transaction management to Vault.
 * Callers must obtain the access context from trusted authentication.
 */
final readonly class Vault
{
    private VaultRecordReader $reader;
    private PayloadCipher $cipher;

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
    }

    /**
     * Issue an immutable record after checking permission to write the schema.
     *
     * @param array<string, mixed> $value
     */
    public function issue(AccessContext $context, #[SensitiveParameter] array $value): Token
    {
        return $this->run(function () use ($context, $value): Token {
            $this->store->requireOutsideTransaction();
            $this->authorize($context, Operation::Issue, null);
            $plaintext = json_encode($this->schema->normalize($value), JSON_THROW_ON_ERROR);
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

            $this->store->insert($id, $tokenHash, $tokenKeyVersion, [
                'bytes' => $payload,
                'keyVersion' => $keyVersion,
                'formatVersion' => $formatVersion,
            ]);

            return $token;
        });
    }

    /**
     * Check the token and authorization now, and defer decryption to a field read.
     * The reader applies the permissions captured here. Keep it within the current request.
     */
    public function resolve(AccessContext $context, #[SensitiveParameter] Token $token): Record
    {
        return $this->run(function () use ($context, $token): Record {
            $this->store->requireOutsideTransaction();
            $record = $this->findRecord($token);
            if ($record['revoked_at'] !== null) {
                throw new VaultException();
            }
            $decision = $this->authorize($context, Operation::Resolve, $record['id']);

            return new Record($record, $decision->fields, $this->reader);
        });
    }

    /** Repeated revocation of an existing record still requires authorization. */
    public function revoke(AccessContext $context, #[SensitiveParameter] Token $token): void
    {
        $this->run(function () use ($context, $token): void {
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
        $this->run(function () use ($context, $token): void {
            $this->store->requireOutsideTransaction();
            $this->store->transaction(function () use ($context, $token): void {
                $id = $this->findRecord($token)['id'];
                $this->authorize($context, Operation::Erase, $id);
                $this->store->erase($id);
            });
        });
    }

    /**
     * @return array{id: string, revoked_at: ?string, payload: string, key_version: string, format_version: int}
     */
    private function findRecord(#[SensitiveParameter] Token $token): array
    {
        $version = $this->keys->activeTokenKeyVersion();
        return $this->store->findRecord($token->lookupHash($this->keys->tokenKey($version)), $version);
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

    /**
     * @template T
     * @param Closure(): T $operation
     * @return T
     */
    private function run(Closure $operation): mixed
    {
        try {
            return $operation();
        } catch (Throwable) {
            throw new VaultException();
        }
    }
}
