<?php

declare(strict_types=1);

use App\Core\Authorization\AccessContext;
use App\Core\Authorization\AccessDecision;
use App\Core\Authorization\AccessRequest;
use App\Core\Authorization\Operation;
use App\Core\Authorization\VaultAuthorizer;
use App\Core\Cryptography\VaultKeyProvider;
use App\Core\Record\Disclosure;
use App\Core\Record\Record;
use App\Core\Record\Schema;
use App\Core\Storage\SqliteVaultStore;
use App\Core\Storage\VaultStore;
use App\Core\Token;
use App\Core\Vault;
use App\Core\VaultException;
use App\Example\AddressVault;

function open_vault_database(string $path): PDO
{
    $pdo = new PDO('sqlite:' . $path);
    $pdo->exec('PRAGMA foreign_keys = ON');

    return $pdo;
}

/** @param (Closure(): void)|null $onDataKeyRead */
function address_vault(
    PDO $pdo,
    ?VaultAuthorizer $authorizer = null,
    ?Closure $onDataKeyRead = null,
    ?VaultStore $store = null,
): Vault {
    $schema = new Schema(
        'address',
        [
            'postal_code' => false,
            'prefecture' => false,
            'city' => false,
            'street' => false,
            'building' => true,
        ],
        [
            'postal_code' => static fn(string $value): string => substr($value, offset: 0, length: 3) . '-****',
        ],
    );

    $authorizer ??= new class implements VaultAuthorizer {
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

    $keys = new class($onDataKeyRead) implements VaultKeyProvider {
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

    return new Vault($store ?? new SqliteVaultStore($pdo, $schema), $schema, $authorizer, $keys);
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

it('rejects a store configured for a different schema', function (): void {
    $store = new SqliteVaultStore($this->pdo, new Schema('other', ['city' => false]));

    expect(fn() => address_vault($this->pdo, store: $store))->toThrow(VaultException::class);
});

it('resolves an address with the field disclosures of the current subject', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $addressVault = new AddressVault($this->vault);
    $address = $addressVault->resolve(new AccessContext('operator'), $token);
    $fullAddress = $addressVault->resolve($this->admin, $token);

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

    $address = new AddressVault($this->vault)->resolve($this->admin, $token);

    expect(fn() => $address->city)->toThrow(VaultException::class);
});

it('reuses the disclosed address fields after the first property read', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $dataKeyReads = 0;
    $vault = address_vault($this->pdo, onDataKeyRead: static function () use (&$dataKeyReads): void {
        $dataKeyReads++;
    });
    $addressVault = new AddressVault($vault);
    $address = $addressVault->resolve(new AccessContext('operator'), $token);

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

    $adminAddress = $addressVault->resolve($this->admin, $token);
    expect($adminAddress->street->value)
        ->toBe('千代田1-1')
        ->and($address->street->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($dataKeyReads)
        ->toBe(2);
});

it('rejects serialization of an address bound to the current request', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $address = new AddressVault($this->vault)->resolve($this->admin, $token);
    $address->city;

    expect(fn() => serialize($address))->toThrow(VaultException::class);
});

it('rejects new resolutions after token revocation or erasure', function (string $operation): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $addressVault = new AddressVault(address_vault(open_vault_database($this->path)));
    $address = $addressVault->resolve($this->admin, $token);

    $this->vault->{$operation}($this->admin, $token);

    expect(fn() => $addressVault->resolve($this->admin, $token))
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
    $addressVault = new AddressVault(address_vault($this->pdo, $authorizer));
    $address = $addressVault->resolve($this->admin, $token);

    $authorizer->city = Disclosure::Denied;

    $city = $addressVault->resolve($this->admin, $token)->city;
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
        ->and($result->read('street')->value)
        ->toBeNull()
        ->and($result->read('building')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($this->vault->resolve($this->admin, $token)->read('building')->disclosure)
        ->toBe(Disclosure::Full)
        ->and(fn() => $this->vault->resolve(new AccessContext('stranger'), $token))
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
