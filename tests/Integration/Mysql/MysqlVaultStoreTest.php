<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Record;
use Azukari\Core\Storage\MysqlVaultStore;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

beforeEach(function (): void {
    $this->createdTables = [];
    $dsn = getenv('VAULT_MYSQL_TEST_DSN');
    if ($dsn === false || $dsn === '') {
        $this->markTestSkipped('Set VAULT_MYSQL_TEST_DSN to an empty MySQL test database.');
    }

    $user = getenv('VAULT_MYSQL_TEST_USER');
    $password = getenv('VAULT_MYSQL_TEST_PASSWORD');
    $this->connect = static fn(array $options = []): PDO => new PDO(
        $dsn,
        $user === false ? '' : $user,
        $password === false ? '' : $password,
        $options + [PDO::ATTR_EMULATE_PREPARES => false],
    );
    $this->pdo = ($this->connect)();
    $this->admin = new AccessContext('admin');
    $this->vault = address_vault($this->pdo, new MysqlVaultStore($this->pdo, AddressVault::schema()));

    $migration = file_get_contents(__DIR__ . '/../../../example/migrations/mysql/001_address.sql');
    $migration .= file_get_contents(__DIR__ . '/../../../example/migrations/mysql/002_blind_indexes.sql');
    foreach (explode(';', $migration) as $sql) {
        $sql = trim($sql);
        if ($sql === '') {
            continue;
        }
        if (preg_match('/\ACREATE TABLE ([a-z_]+)\b/', $sql, $matches) !== 1) {
            throw new RuntimeException('Expected a CREATE TABLE statement in the MySQL test migration.');
        }
        $this->pdo->exec($sql);
        $this->createdTables[] = $matches[1];
    }
});

afterEach(function (): void {
    foreach (array_reverse($this->createdTables) as $table) {
        $this->pdo->exec("DROP TABLE {$table}");
    }
});

it('rolls back issuance and retains the encryption attempt when the payload write fails', function (): void {
    $this->pdo->exec('ALTER TABLE address_vault ADD CONSTRAINT reject_payload CHECK (format_version = 2)');

    expect(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and((int) $this->pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(1);

    $this->pdo->exec('ALTER TABLE address_vault DROP CHECK reject_payload');
    $token = $this->vault->issue($this->admin, sample_address());
    expect($this->vault->resolve($this->admin, $token)->read('city')->value)->toBe('千代田区');
});

it('resolves records across connections with batch order and field permissions', function (): void {
    $otherConnection = ($this->connect)();
    $otherVault = address_vault($otherConnection, new MysqlVaultStore($otherConnection, AddressVault::schema()));
    $tokyo = $this->vault->issue($this->admin, sample_address());
    $osaka = $this->vault->issue($this->admin, array_replace(sample_address(), ['prefecture' => '大阪府']));

    $records = $otherVault->resolveMany($this->admin, [$osaka, $tokyo, $osaka]);
    $operatorRecord = $otherVault->resolveMany(new AccessContext('operator'), [$tokyo])[0];

    expect($otherVault->resolve($this->admin, $tokyo)->read('prefecture')->value)
        ->toBe('東京都')
        ->and(array_map(static fn(Record $record): ?string => $record->read('prefecture')->value, $records))
        ->toBe(['大阪府', '東京都', '大阪府'])
        ->and($operatorRecord->read('prefecture')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($operatorRecord->read('postal_code')->disclosure)
        ->toBe(Disclosure::Masked);
});

it('finds indexed records across connections and removes their tags on erasure', function (): void {
    $indexed = indexed_vault($this->pdo);
    $token = $indexed->issue($this->admin, ['city' => '千代田区', 'building' => '本館']);
    $reader = indexed_vault_search(($this->connect)());

    expect($reader->searchExact($this->admin, 'city', '千代田区')[0]->read('building')->value)->toBe('本館');

    $indexed->revoke($this->admin, $token);
    expect($reader->searchExact($this->admin, 'city', '千代田区'))->toBe([]);

    $indexed->erase($this->admin, $token);
    expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())->toBe(0);
});

it('enforces the encryption attempt limit with MySQL found rows enabled', function (): void {
    $otherConnection = ($this->connect)([Pdo\Mysql::ATTR_FOUND_ROWS => true]);
    $otherVault = address_vault($otherConnection, new MysqlVaultStore($otherConnection, AddressVault::schema()));
    $this->pdo->exec("INSERT INTO vault_encryption_usage (key_version, attempts) VALUES ('data-1', 16777215)");

    $this->vault->issue($this->admin, sample_address());

    expect(fn() => $otherVault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(16_777_216);
});

it('preserves the first revocation time and erases only the revoked record', function (): void {
    $otherConnection = ($this->connect)();
    $otherVault = address_vault($otherConnection, new MysqlVaultStore($otherConnection, AddressVault::schema()));
    $tokyo = $this->vault->issue($this->admin, sample_address());
    $osaka = $this->vault->issue($this->admin, array_replace(sample_address(), ['prefecture' => '大阪府']));

    $this->vault->revoke($this->admin, $tokyo);
    $revokedAt = $this->pdo->query('SELECT revoked_at FROM vault_tokens WHERE revoked_at IS NOT NULL')->fetchColumn();
    $this->vault->revoke($this->admin, $tokyo);

    expect($revokedAt)
        ->toBeString()
        ->and($this->pdo->query('SELECT revoked_at FROM vault_tokens WHERE revoked_at IS NOT NULL')->fetchColumn())
        ->toBe($revokedAt)
        ->and(fn() => $otherVault->resolveMany($this->admin, [$osaka, $tokyo]))
        ->toThrow(VaultException::class);

    $this->vault->erase($this->admin, $tokyo);

    expect(fn() => $otherVault->resolve($this->admin, $tokyo))
        ->toThrow(VaultException::class)
        ->and($otherVault->resolve($this->admin, $osaka)->read('prefecture')->value)
        ->toBe('大阪府')
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(1)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(1);
});
