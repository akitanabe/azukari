<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\TokenAnchorAccessRequest;
use Azukari\Core\Authorization\TokenAnchorAuthorizer;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Cryptography\BlindIndexKeyProvider;
use Azukari\Core\Cryptography\OpenSslPayloadCipher;
use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Storage\BlindIndexStore;
use Azukari\Core\Storage\MysqlVaultStore;
use Azukari\Core\Storage\SqliteVaultStore;
use Azukari\Core\Storage\VaultStore;
use Azukari\Core\Vault;
use Azukari\Core\VaultSearch;
use Azukari\Example\AddressVault;

function address_vault(PDO $pdo, ?VaultStore $store = null): Vault
{
    $schema = AddressVault::schema();

    return new Vault($store ?? vault_store($pdo, $schema), $schema, address_authorizer(), address_keys());
}

function anchored_vault(PDO $pdo, Schema $schema, TokenAnchorAuthorizer $policy): Vault
{
    return new Vault(vault_store($pdo, $schema), $schema, combined_authorizer($policy), address_keys());
}

function combined_authorizer(TokenAnchorAuthorizer $policy): VaultAuthorizer&TokenAnchorAuthorizer
{
    return new class($policy) implements VaultAuthorizer, TokenAnchorAuthorizer {
        public function __construct(
            private TokenAnchorAuthorizer $policy,
        ) {}

        public function authorize(AccessRequest $request): AccessDecision
        {
            return address_authorizer()->authorize($request);
        }

        public function authorizeAnchor(TokenAnchorAccessRequest $request): bool
        {
            return $this->policy->authorizeAnchor($request);
        }
    };
}

function address_authorizer(): VaultAuthorizer
{
    return new class implements VaultAuthorizer {
        public function authorize(AccessRequest $request): AccessDecision
        {
            return match ($request->context->subjectId) {
                'admin' => new AccessDecision(true, array_fill_keys($request->fields, Disclosure::Full)),
                'operator' => $request->operation === Operation::Resolve
                    ? new AccessDecision(true, [
                        'postal_code' => Disclosure::Masked,
                        'city' => Disclosure::Full,
                        'street' => Disclosure::Masked,
                    ])
                    : new AccessDecision(false),
                default => new AccessDecision(false),
            };
        }
    };
}

/** @param (Closure(): void)|null $onDataKeyRead */
function address_keys(?Closure $onDataKeyRead = null): BlindIndexKeyProvider
{
    return new class($onDataKeyRead) implements BlindIndexKeyProvider {
        public function indexKey(): string
        {
            return str_repeat('i', times: 32);
        }

        public function __construct(
            private readonly ?Closure $onDataKeyRead,
        ) {}

        public function activeTokenKeyVersion(): string
        {
            return 'token-1';
        }

        public function tokenKey(string $version): string
        {
            return str_repeat('t', times: 32);
        }

        public function activeDataKeyVersion(): string
        {
            return 'data-1';
        }

        public function dataKey(string $version): string
        {
            if ($this->onDataKeyRead !== null) {
                ($this->onDataKeyRead)();
            }

            return str_repeat('d', times: 32);
        }
    };
}

/** @param (Closure(): void)|null $onDataKeyRead */
function address_vault_for(
    PDO $pdo,
    AccessContext $context,
    ?VaultAuthorizer $authorizer = null,
    ?Closure $onDataKeyRead = null,
): AddressVault {
    return AddressVault::create(
        store: new SqliteVaultStore($pdo, AddressVault::schema()),
        authorizer: $authorizer ?? address_authorizer(),
        keys: address_keys($onDataKeyRead),
        context: $context,
    );
}

function sample_address(): array
{
    return [
        'postal_code' => '100-0001',
        'prefecture' => '東京都',
        'city' => '千代田区',
        'street' => '千代田1-1',
        'building' => null,
    ];
}

function indexed_vault(PDO $pdo): Vault
{
    $schema = indexed_schema();

    return new Vault(vault_store($pdo, $schema), $schema, address_authorizer(), address_keys());
}

function indexed_vault_search(PDO $pdo, ?VaultAuthorizer $authorizer = null): VaultSearch
{
    $schema = indexed_schema();

    return new VaultSearch(vault_store($pdo, $schema), $schema, $authorizer ?? address_authorizer(), address_keys());
}

function indexed_schema(): Schema
{
    return new Schema('address', ['city' => false, 'building' => true], referenceKey: null, blindIndexes: [
        SearchIndex::exact('city'),
        SearchIndex::exact('building'),
    ]);
}

function vault_store(PDO $pdo, Schema $schema): BlindIndexStore
{
    return match ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME)) {
        'mysql' => new MysqlVaultStore($pdo, $schema),
        'sqlite' => new SqliteVaultStore($pdo, $schema),
    };
}

function alternate_payload_cipher(): PayloadCipher
{
    return new class implements PayloadCipher {
        public function formatVersion(): int
        {
            return 2;
        }

        public function encrypt(string $plaintext, string $key, string $aad): string
        {
            return new OpenSslPayloadCipher()->encrypt($plaintext, $key, 'test-format:' . $aad);
        }

        public function decrypt(string $payload, string $key, string $aad): string
        {
            return new OpenSslPayloadCipher()->decrypt($payload, $key, 'test-format:' . $aad);
        }
    };
}
