<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Cryptography\OpenSslPayloadCipher;
use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Record;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\ValueState;
use Azukari\Core\Storage\SqliteVaultStore;
use Azukari\Core\Storage\VaultStore;
use Azukari\Core\Token;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

function open_vault_database(string $path): PDO
{
    $pdo = new PDO('sqlite:' . $path);
    $pdo->exec('PRAGMA foreign_keys = ON');

    return $pdo;
}

function address_vault(PDO $pdo, ?VaultStore $store = null): Vault
{
    $schema = AddressVault::schema();

    return new Vault($store ?? new SqliteVaultStore($pdo, $schema), $schema, address_authorizer(), address_keys());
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
function address_keys(?Closure $onDataKeyRead = null): VaultKeyProvider
{
    return new class($onDataKeyRead) implements Azukari\Core\Cryptography\BlindIndexKeyProvider {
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

beforeEach(function (): void {
    $this->path = tempnam(sys_get_temp_dir(), prefix: 'vault-test-');
    $this->pdo = open_vault_database($this->path);
    $this->pdo->exec(file_get_contents(__DIR__ . '/../example/migrations/001_address.sql'));
    $this->vault = address_vault($this->pdo);
    $this->admin = new AccessContext('admin');
});

afterEach(function (): void {
    unset($this->vault, $this->pdo);
    unlink($this->path);
});

it('returns the issued value to an authorized subject across connections', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $otherVault = address_vault(open_vault_database($this->path));
    $result = $otherVault->resolve($this->admin, new Token($token->value));
    expect($result)->toBeInstanceOf(Record::class);

    foreach (sample_address() as $field => $value) {
        $resolved = $result->read($field);
        expect($resolved->disclosure)->toBe(Disclosure::Full)->and($resolved->value)->toBe($value);
    }
});

it('issues and resolves records using the configured payload format', function (): void {
    $cipher = new class implements PayloadCipher {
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
    $schema = AddressVault::schema();
    $writer = new Vault(
        new SqliteVaultStore($this->pdo, $schema),
        $schema,
        address_authorizer(),
        address_keys(),
        $cipher,
    );
    $token = $writer->issue($this->admin, sample_address());
    $reader = AddressVault::create(
        new SqliteVaultStore(open_vault_database($this->path), $schema),
        address_authorizer(),
        address_keys(),
        $this->admin,
        $cipher,
    );

    expect($reader->resolve($token)->city->value)
        ->toBe('千代田区')
        ->and(fn() => $this->vault->resolve($this->admin, $token)->read('city'))
        ->toThrow(VaultException::class);
});

it('rejects a store configured for a different schema', function (): void {
    $store = new SqliteVaultStore($this->pdo, new Schema('other', ['city' => false]));

    expect(fn() => address_vault($this->pdo, store: $store))->toThrow(VaultException::class);
});

it('resolves an address with the field disclosures of the subject bound at creation', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $address = address_vault_for($this->pdo, new AccessContext('operator'))->resolve($token);
    $fullAddress = address_vault_for($this->pdo, $this->admin)->resolve($token);

    expect($address->postalCode->disclosure)
        ->toBe(Disclosure::Masked)
        ->and($address->postalCode->value)
        ->toBe('100-****')
        ->and($address->city->value)
        ->toBe('千代田区')
        ->and($address->street->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($address->building->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($fullAddress->prefecture->value)
        ->toBe('東京都')
        ->and($fullAddress->building->disclosure)
        ->toBe(Disclosure::Full)
        ->and($fullAddress->building->value)
        ->toBeNull();
});

it('defers payload authentication until reading an address property', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $this->pdo->exec('UPDATE address_vault SET payload = zeroblob(length(payload))');

    $address = address_vault_for($this->pdo, $this->admin)->resolve($token);

    expect(fn() => $address->city)->toThrow(VaultException::class);
});

it('reuses the disclosed address fields after the first property read', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $dataKeyReads = 0;
    $onDataKeyRead = static function () use (&$dataKeyReads): void {
        $dataKeyReads++;
    };
    $addressVault = address_vault_for($this->pdo, new AccessContext('operator'), onDataKeyRead: $onDataKeyRead);
    $address = $addressVault->resolve($token);

    expect($dataKeyReads)
        ->toBe(0)
        ->and($address->city->value)
        ->toBe('千代田区')
        ->and($dataKeyReads)
        ->toBe(1)
        ->and($address->postalCode->value)
        ->toBe('100-****')
        ->and($address->street->value)
        ->toBeNull()
        ->and($address->city->value)
        ->toBe('千代田区')
        ->and($dataKeyReads)
        ->toBe(1);

    $adminAddress = address_vault_for($this->pdo, $this->admin, onDataKeyRead: $onDataKeyRead)->resolve($token);
    expect($adminAddress->street->value)
        ->toBe('千代田1-1')
        ->and($address->street->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($dataKeyReads)
        ->toBe(2);
});

it('rejects serialization of an address bound to the current request', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $address = address_vault_for($this->pdo, $this->admin)->resolve($token);
    $address->city;

    expect(fn() => serialize($address))->toThrow(VaultException::class);
});

it('rejects new resolutions after token revocation or erasure', function (string $operation): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $addressVault = address_vault_for(open_vault_database($this->path), $this->admin);
    $address = $addressVault->resolve($token);

    $this->vault->{$operation}($this->admin, $token);

    expect(fn() => $addressVault->resolve($token))
        ->toThrow(VaultException::class)
        ->and($address->city->value)
        ->toBe('千代田区');
})->with(['revoke', 'erase']);

it('uses the field permissions decided when each address is resolved', function (): void {
    $authorizer = new class implements VaultAuthorizer {
        public Disclosure $city = Disclosure::Full;

        public function authorize(AccessRequest $request): AccessDecision
        {
            return new AccessDecision(true, ['city' => $this->city]);
        }
    };
    $token = $this->vault->issue($this->admin, sample_address());
    $addressVault = address_vault_for($this->pdo, $this->admin, $authorizer);
    $address = $addressVault->resolve($token);

    $authorizer->city = Disclosure::Denied;

    $city = $addressVault->resolve($token)->city;
    expect($address->city->value)
        ->toBe('千代田区')
        ->and($city->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($city->value)
        ->toBeNull();
});

it('rejects invalid data and unauthorized issuance without creating a token', function (): void {
    expect(fn() => $this->vault->issue($this->admin, ['city' => '千代田区']))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->issue(new AccessContext('operator'), sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0);
});

it('returns only the allowed disclosures and preserves the distinction between denied and null', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $result = $this->vault->resolve(new AccessContext('operator'), $token);

    expect($result->read('postal_code')->disclosure)
        ->toBe(Disclosure::Masked)
        ->and($result->read('postal_code')->value)
        ->toBe('100-****')
        ->and($result->read('city')->value)
        ->toBe('千代田区')
        ->and($result->read('street')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($result->read('street')->state)
        ->toBe(ValueState::Unavailable)
        ->and($result->read('street')->value)
        ->toBeNull()
        ->and($result->read('building')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($this->vault->resolve($this->admin, $token)->read('building')->disclosure)
        ->toBe(Disclosure::Full)
        ->and(fn() => $this->vault->resolve(new AccessContext('stranger'), $token))
        ->toThrow(VaultException::class);
});

it('resolves tokens in input order with duplicates and per-record disclosures', function (): void {
    $tokyo = $this->vault->issue($this->admin, sample_address());
    $tokyoId = $this->pdo->query('SELECT vault_id FROM address_vault LIMIT 1')->fetchColumn();
    $osaka = $this->vault->issue($this->admin, array_replace(sample_address(), ['prefecture' => '大阪府']));
    $authorizer = new class($tokyoId) implements VaultAuthorizer {
        public function __construct(
            private readonly string $tokyoId,
        ) {}

        public function authorize(AccessRequest $request): AccessDecision
        {
            if ($request->context->subjectId === 'operator' && $request->vaultId === $this->tokyoId) {
                return new AccessDecision(false);
            }

            return new AccessDecision(true, [
                'prefecture' => $request->vaultId === $this->tokyoId ? Disclosure::Denied : Disclosure::Full,
            ]);
        }
    };
    $dataKeyReads = 0;
    $vault = new Vault(
        new SqliteVaultStore($this->pdo, AddressVault::schema()),
        AddressVault::schema(),
        $authorizer,
        address_keys(static function () use (&$dataKeyReads): void {
            ++$dataKeyReads;
        }),
    );

    $records = $vault->resolveMany($this->admin, [$osaka, $tokyo, $osaka]);

    expect($dataKeyReads)
        ->toBe(0)
        ->and(array_map(static fn(Record $record): ?string => $record->read('prefecture')->value, $records))
        ->toBe(['大阪府', null, '大阪府'])
        ->and($vault->resolveMany($this->admin, []))
        ->toBe([])
        ->and(fn() => $vault->resolveMany(new AccessContext('operator'), [$osaka, $tokyo]))
        ->toThrow(VaultException::class);
});

it('rejects a batch when any token is missing, revoked, or unauthorized', function (): void {
    $active = $this->vault->issue($this->admin, sample_address());
    $revoked = $this->vault->issue($this->admin, sample_address());
    $this->vault->revoke($this->admin, $revoked);
    $missing = new Token(bin2hex(random_bytes(32)));

    expect(fn() => $this->vault->resolveMany($this->admin, [$active, $missing]))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->resolveMany($this->admin, [$active, $revoked]))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->resolveMany(new AccessContext('stranger'), [$active]))
        ->toThrow(VaultException::class);
});

it('resolves a SQLite batch across multiple lookups', function (): void {
    $pdo = open_vault_database(':memory:');
    $pdo->exec(file_get_contents(__DIR__ . '/../example/migrations/001_address.sql'));
    $vault = address_vault($pdo);
    $tokens = [];
    for ($position = 0; $position < 501; ++$position) {
        $tokens[] = $vault->issue($this->admin, array_replace(sample_address(), ['street' => "street {$position}"]));
    }

    $records = $vault->resolveMany($this->admin, $tokens);

    expect($records)
        ->toHaveCount(501)
        ->and($records[499]->read('street')->value)
        ->toBe('street 499')
        ->and($records[500]->read('street')->value)
        ->toBe('street 500');
});

it('distinguishes missing fields from stored nulls without revealing denied fields', function (): void {
    $oldSchema = new Schema('address', ['prefecture' => false, 'city' => false, 'street' => false]);
    $oldVault = new Vault(
        new SqliteVaultStore($this->pdo, $oldSchema),
        $oldSchema,
        address_authorizer(),
        address_keys(),
    );
    $oldData = array_diff_key(sample_address(), ['building' => true, 'postal_code' => true]);
    $oldToken = $oldVault->issue($this->admin, $oldData);
    $currentToken = $this->vault->issue($this->admin, sample_address());

    $admin = address_vault_for($this->pdo, $this->admin);
    $oldAddress = $admin->resolve($oldToken);
    $currentAddress = $admin->resolve($currentToken);
    expect($oldAddress->city->value)
        ->toBe('千代田区')
        ->and($oldAddress->building->disclosure)
        ->toBe(Disclosure::Full)
        ->and($oldAddress->building->state)
        ->toBe(ValueState::Missing)
        ->and($oldAddress->building->value)
        ->toBeNull()
        ->and($currentAddress->building->state)
        ->toBe(ValueState::Present)
        ->and($currentAddress->building->value)
        ->toBeNull();

    $operator = address_vault_for($this->pdo, new AccessContext('operator'));
    $oldDisclosure = $operator->resolve($oldToken);
    $currentDisclosure = $operator->resolve($currentToken);
    expect($oldDisclosure->postalCode->disclosure)
        ->toBe(Disclosure::Masked)
        ->and($oldDisclosure->postalCode->state)
        ->toBe(ValueState::Missing)
        ->and($oldDisclosure->postalCode->value)
        ->toBeNull()
        ->and($currentDisclosure->postalCode->state)
        ->toBe(ValueState::Present)
        ->and($oldDisclosure->building->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($oldDisclosure->building->state)
        ->toBe(ValueState::Unavailable)
        ->and($oldDisclosure->building->value)
        ->toBeNull()
        ->and($oldDisclosure->building)
        ->toEqual($currentDisclosure->building)
        ->and(fn() => $this->vault->issue($this->admin, $oldData))
        ->toThrow(VaultException::class);
});

it('fails closed when stored ciphertext fails authentication', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $this->pdo->exec('UPDATE address_vault SET payload = zeroblob(length(payload))');

    $record = $this->vault->resolve($this->admin, $token);
    expect(fn() => $record->read('city'))->toThrow(VaultException::class);
});

it('authorizes revocation and erasure independently of reads', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $operator = new AccessContext('operator');

    expect(fn() => $this->vault->revoke($operator, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->erase($operator, $token))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($operator, $token)->read('city')->value)
        ->toBe('千代田区');
});

it('makes revocation visible to the next read and allows erasing a revoked token', function (): void {
    $this->pdo->exec('PRAGMA journal_mode = WAL');
    $token = $this->vault->issue($this->admin, sample_address());
    $otherVault = address_vault(open_vault_database($this->path));
    $otherVault->resolve($this->admin, $token);

    $this->vault->revoke($this->admin, $token);
    $this->vault->revoke($this->admin, $token);

    expect(fn() => $otherVault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(1);

    $this->vault->erase($this->admin, $token);

    expect(fn() => $otherVault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(0)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0);
});

it('rejects a read that would reuse a caller transaction snapshot from before revocation', function (): void {
    $this->pdo->exec('PRAGMA journal_mode = WAL');
    $token = $this->vault->issue($this->admin, sample_address());
    $reader = open_vault_database($this->path);
    $otherVault = address_vault($reader);
    $reader->beginTransaction();
    $reader->query('SELECT id FROM vault_tokens')->fetchColumn();

    $this->vault->revoke($this->admin, $token);

    expect(fn() => $otherVault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($reader->inTransaction())
        ->toBeTrue();

    $reader->rollBack();
});

it('rolls back both issuance and erasure when a storage write fails', function (): void {
    $this->pdo->exec(
        "CREATE TRIGGER reject_payload BEFORE INSERT ON address_vault BEGIN SELECT RAISE(ABORT, 'test'); END",
    );

    expect(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0);

    $this->pdo->exec('DROP TRIGGER reject_payload');
    $token = $this->vault->issue($this->admin, sample_address());
    $this->pdo->exec(
        "CREATE TRIGGER reject_erase BEFORE DELETE ON vault_tokens BEGIN SELECT RAISE(ABORT, 'test'); END",
    );

    expect(fn() => $this->vault->erase($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区');
});

it('rejects issuance after the data key reaches its encryption limit across connections', function (): void {
    $this->pdo->exec("INSERT INTO vault_encryption_usage (key_version, attempts) VALUES ('data-1', 16777215)");
    $otherVault = address_vault(open_vault_database($this->path));
    $token = $otherVault->issue($this->admin, sample_address());

    expect(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区');
});

function indexed_vault(PDO $pdo, ?VaultAuthorizer $authorizer = null): Vault
{
    $schema = new Schema('address', ['city' => false, 'building' => true], blindIndexes: ['city', 'building']);
    $store = match ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME)) {
        'mysql' => new Azukari\Core\Storage\MysqlVaultStore($pdo, $schema),
        default => new SqliteVaultStore($pdo, $schema),
    };
    return new Vault($store, $schema, $authorizer ?? address_authorizer(), address_keys());
}

describe('blind indexes', function (): void {
    beforeEach(function (): void {
        $this->pdo->exec(file_get_contents(__DIR__ . '/../example/migrations/002_blind_indexes.sql'));
        $this->indexed = indexed_vault($this->pdo);
    });

    it('matches only the selected field exactly and excludes revoked and erased records', function (): void {
        $a = $this->indexed->issue($this->admin, ['city' => '中央区', 'building' => null]);
        $b = $this->indexed->issue($this->admin, ['city' => '中央区', 'building' => '別館']);
        $this->indexed->issue($this->admin, ['city' => '中央区東', 'building' => '中央区']);
        $reader = indexed_vault(open_vault_database($this->path));
        expect($reader->searchExact($this->admin, 'city', '中央区'))
            ->toHaveCount(2)
            ->and($reader->searchExact($this->admin, 'building', ''))
            ->toBe([]);
        $this->indexed->revoke($this->admin, $a);
        $matches = $reader->searchExact($this->admin, 'city', '中央区');
        expect($matches)->toHaveCount(1)->and($matches[0]->read('building')->value)->toBe('別館');
        $this->indexed->erase($this->admin, $b);
        expect($reader->searchExact($this->admin, 'city', '中央区'))
            ->toBe([])
            ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
            ->toBe(3);
    });

    it('removes tags even when erasing through an unindexed SQLite connection', function (): void {
        $token = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
        $connection = new PDO('sqlite:' . $this->path);
        $connection->exec('PRAGMA foreign_keys = OFF');
        address_vault($connection)->erase($this->admin, $token);
        expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())->toBe(0);
    });

    it('separates tags by field and omits null values', function (): void {
        $this->indexed->issue($this->admin, ['city' => '東京', 'building' => '東京']);
        $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
        $tags = $this->pdo->query('SELECT tag FROM vault_blind_indexes')->fetchAll(PDO::FETCH_COLUMN);
        expect($tags)->toHaveCount(3)->and(array_unique($tags))->toHaveCount(2)->and($tags)->not->toContain('東京');
    });

    it('rejects unauthorized or unconfigured searches even without hits', function (): void {
        expect(fn() => $this->indexed->searchExact(new AccessContext('operator'), 'city', 'x'))
            ->toThrow(VaultException::class)
            ->and(fn() => $this->vault->searchExact($this->admin, 'city', 'x'))
            ->toThrow(VaultException::class)
            ->and(fn() => $this->indexed->searchExact($this->admin, 'unknown', 'x'))
            ->toThrow(VaultException::class);
    });

    it('requires explicit full search permission even for a masked field', function (): void {
        $policy = new class implements VaultAuthorizer {
            public function authorize(AccessRequest $request): AccessDecision
            {
                return new AccessDecision(true, ['city' => Disclosure::Masked]);
            }
        };
        $vault = indexed_vault($this->pdo, $policy);
        expect(fn() => $vault->searchExact($this->admin, 'city', '東京'))->toThrow(VaultException::class);
    });

    it('checks row search and resolve permissions before decrypting and only discloses allowed fields', function (): void {
        $ids = [];
        foreach (['A', 'B', 'C'] as $building) {
            $this->indexed->issue($this->admin, ['city' => '中央区', 'building' => $building]);
            $ids[] = $this->pdo->query('SELECT id FROM vault_tokens ORDER BY rowid DESC LIMIT 1')->fetchColumn();
        }
        $this->pdo
            ->prepare("UPDATE address_vault SET payload = X'00' WHERE vault_id IN (?, ?)")
            ->execute([$ids[0], $ids[1]]);
        $policy = new class($ids) implements VaultAuthorizer {
            public function __construct(
                private array $ids,
            ) {}

            public function authorize(AccessRequest $request): AccessDecision
            {
                return match ($request->operation) {
                    Operation::Search => new AccessDecision($request->vaultId !== $this->ids[0], [
                        'city' => Disclosure::Full,
                    ]),
                    Operation::Resolve => new AccessDecision($request->vaultId !== $this->ids[1], [
                        'building' => Disclosure::Full,
                    ]),
                    default => new AccessDecision(false),
                };
            }
        };
        $matches = indexed_vault($this->pdo, $policy)->searchExact($this->admin, 'city', '中央区');
        expect($matches)
            ->toHaveCount(1)
            ->and($matches[0]->read('city')->disclosure)
            ->toBe(Disclosure::Denied)
            ->and($matches[0]->read('building')->value)
            ->toBe('C');
    });

    it('rejects a false candidate after decrypting its actual value', function (): void {
        $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
        $tag = $this->pdo->query('SELECT tag FROM vault_blind_indexes')->fetchColumn();
        $this->indexed->issue($this->admin, ['city' => '大阪', 'building' => null]);
        $this->pdo->prepare('UPDATE vault_blind_indexes SET tag = ?')->execute([$tag]);
        $matches = $this->indexed->searchExact($this->admin, 'city', '東京');
        expect($matches)->toHaveCount(1)->and($matches[0]->read('city')->value)->toBe('東京');
    });

    it('rolls back the entire issue if index insertion fails', function (): void {
        $this->pdo->exec(
            "CREATE TRIGGER reject_tag BEFORE INSERT ON vault_blind_indexes BEGIN SELECT RAISE(ABORT, 'test'); END",
        );
        expect(fn() => $this->indexed->issue($this->admin, [
            'city' => '東京',
            'building' => null,
        ]))->toThrow(VaultException::class);
        foreach (['vault_tokens', 'address_vault', 'vault_blind_indexes'] as $table) {
            expect((int) $this->pdo->query("SELECT COUNT(*) FROM {$table}")->fetchColumn())->toBe(0);
        }
    });
});
