<?php

declare(strict_types=1);

namespace App;

use Closure;
use PDO;
use SensitiveParameter;
use Throwable;

/**
 * Uses a dedicated SQLite connection in exception mode and a registered schema.
 * The connection must remain outside caller-managed transactions.
 * Callers must obtain the access context from trusted authentication.
 */
final readonly class Vault
{
    private SqliteVaultStore $store;

    public function __construct(
        PDO $pdo,
        private Schema $schema,
        private VaultAuthorizer $authorizer,
        private VaultKeyProvider $keys,
    ) {
        $this->store = new SqliteVaultStore($pdo, $schema);
    }

    /**
     * Issue an immutable record after checking permission to write the schema.
     *
     * @param array<string, mixed> $value
     */
    public function issue(AccessContext $context, #[SensitiveParameter] array $value): Token
    {
        return $this->run(function () use ($context, $value): Token {
            $this->store->requireIdleConnection();
            $this->authorize($context, Operation::Issue, null);
            $plaintext = json_encode($this->schema->normalize($value), JSON_THROW_ON_ERROR);
            $token = new Token(bin2hex(random_bytes(32)));
            $id = bin2hex(random_bytes(16));
            $tokenKeyVersion = $this->keys->activeTokenKeyVersion();
            $tokenHash = $token->lookupHash($this->keys->tokenKey($tokenKeyVersion));
            $keyVersion = $this->keys->activeDataKeyVersion();
            $key = $this->keys->dataKey($keyVersion);
            $this->store->reserveEncryptionAttempt($keyVersion);
            $payload = PayloadCipher::encrypt(
                $plaintext,
                $key,
                random_bytes(PayloadCipher::NONCE_LENGTH),
                PayloadCipher::associatedData($id, $this->schema->name, $keyVersion),
            );

            $this->store->insert($id, $tokenHash, $tokenKeyVersion, [
                'bytes' => $payload,
                'keyVersion' => $keyVersion,
                'formatVersion' => PayloadCipher::FORMAT_VERSION,
            ]);

            return $token;
        });
    }

    /**
     * Check the token and authorization now, and defer decryption to a field read.
     * The reader applies the permissions captured here. Keep it within the current request.
     */
    public function resolve(AccessContext $context, #[SensitiveParameter] Token $token): DeferredRecord
    {
        return $this->run(function () use ($context, $token): DeferredRecord {
            $this->store->requireIdleConnection();
            $record = $this->findRecord($token);
            if ($record['revoked_at'] !== null) {
                throw new VaultException();
            }
            $decision = $this->authorize($context, Operation::Resolve, $record['id']);

            return new DeferredRecord(fn(string $field): DisclosureValue => $this->run(function () use (
                $decision,
                $record,
                $field,
            ): DisclosureValue {
                $values = array_intersect_key($this->decodeRecord($record), [$field => true]);

                return $this->schema->disclose($values, $decision->fields)[$field] ?? throw new VaultException();
            }));
        });
    }

    /** Repeated revocation of an existing record still requires authorization. */
    public function revoke(AccessContext $context, #[SensitiveParameter] Token $token): void
    {
        $this->run(function () use ($context, $token): void {
            $this->store->requireIdleConnection();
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
            $this->store->requireIdleConnection();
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
     * @param array{id: string, payload: string, key_version: string, format_version: int} $record
     * @return array<string, string|null>
     */
    private function decodeRecord(#[SensitiveParameter] array $record): array
    {
        if ($record['format_version'] !== PayloadCipher::FORMAT_VERSION) {
            throw new VaultException();
        }

        $plaintext = PayloadCipher::decrypt(
            $record['payload'],
            $this->keys->dataKey($record['key_version']),
            PayloadCipher::associatedData($record['id'], $this->schema->name, $record['key_version']),
        );

        return $this->schema->normalize(json_decode($plaintext, associative: true, flags: JSON_THROW_ON_ERROR));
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
