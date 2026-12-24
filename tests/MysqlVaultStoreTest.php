<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Record;
use Azukari\Core\Storage\MysqlVaultStore;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

it('stores, resolves in batches, revokes, and erases MySQL records', function (): void {
    $dsn = getenv('VAULT_MYSQL_TEST_DSN');
    if ($dsn === false || $dsn === '') {
        $this->markTestSkipped('Set VAULT_MYSQL_TEST_DSN to an empty MySQL test database.');
    }

    $connect = static fn(bool $foundRows = false): PDO => new PDO(
        $dsn,
        getenv('VAULT_MYSQL_TEST_USER') ?: '',
        getenv('VAULT_MYSQL_TEST_PASSWORD') ?: '',
        [PDO::ATTR_EMULATE_PREPARES => false, Pdo\Mysql::ATTR_FOUND_ROWS => $foundRows],
    );
    $pdo = $connect();
    $schema = AddressVault::schema();
    $admin = new AccessContext('admin');
    $operator = new AccessContext('operator');
    $vault = address_vault($pdo, new MysqlVaultStore($pdo, $schema));

    $createdTables = [];
    try {
        $migration = file_get_contents(__DIR__ . '/../example/migrations/mysql/001_address.sql');
        $migration .= file_get_contents(__DIR__ . '/../example/migrations/mysql/002_blind_indexes.sql');
        foreach (explode(';', $migration) as $sql) {
            if (trim($sql) === '') {
                continue;
            }
            expect(preg_match('/\ACREATE TABLE ([a-z_]+)\b/', trim($sql), $matches))->toBe(1);
            $pdo->exec($sql);
            $createdTables[] = $matches[1];
        }

        $pdo->exec('ALTER TABLE address_vault ADD CONSTRAINT reject_payload CHECK (format_version = 2)');
        expect(fn() => $vault->issue($admin, sample_address()))
            ->toThrow(VaultException::class)
            ->and((int) $pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
            ->toBe(0)
            ->and((int) $pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
            ->toBe(1);
        $pdo->exec('ALTER TABLE address_vault DROP CHECK reject_payload');

        $otherConnection = $connect(foundRows: true);
        $otherVault = address_vault($otherConnection, new MysqlVaultStore($otherConnection, $schema));
        $tokyo = $vault->issue($admin, sample_address());
        $osaka = $vault->issue($admin, array_replace(sample_address(), ['prefecture' => '大阪府']));
        $records = $otherVault->resolveMany($admin, [$osaka, $tokyo, $osaka]);
        $operatorRecord = $otherVault->resolveMany($operator, [$tokyo])[0];

        expect($otherVault->resolve($admin, $tokyo)->read('prefecture')->value)
            ->toBe('東京都')
            ->and(array_map(static fn(Record $record): ?string => $record->read('prefecture')->value, $records))
            ->toBe(['大阪府', '東京都', '大阪府'])
            ->and($operatorRecord->read('prefecture')->disclosure)
            ->toBe(Disclosure::Denied)
            ->and($operatorRecord->read('postal_code')->disclosure)
            ->toBe(Disclosure::Masked);

        $indexed = indexed_vault($pdo);
        $indexedToken = $indexed->issue($admin, ['city' => '千代田区', 'building' => '本館']);
        $reader = indexed_vault($otherConnection);
        expect($reader->searchExact($admin, 'city', '千代田区')[0]->read('building')->value)->toBe('本館');
        $indexed->revoke($admin, $indexedToken);
        expect($reader->searchExact($admin, 'city', '千代田区'))->toBe([]);
        $indexed->erase($admin, $indexedToken);
        expect((int) $pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())->toBe(0);

        $pdo->exec("UPDATE vault_encryption_usage SET attempts = 16777215 WHERE key_version = 'data-1'");
        $vault->issue($admin, sample_address());
        expect(fn() => $otherVault->issue($admin, sample_address()))
            ->toThrow(VaultException::class)
            ->and((int) $pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
            ->toBe(16777216);

        $vault->revoke($admin, $tokyo);
        $revokedAt = $pdo->query('SELECT revoked_at FROM vault_tokens WHERE revoked_at IS NOT NULL')->fetchColumn();
        $vault->revoke($admin, $tokyo);
        expect($revokedAt)
            ->toBeString()
            ->and($pdo->query('SELECT revoked_at FROM vault_tokens WHERE revoked_at IS NOT NULL')->fetchColumn())
            ->toBe($revokedAt)
            ->and(fn() => $otherVault->resolveMany($admin, [$osaka, $tokyo]))
            ->toThrow(VaultException::class);

        $vault->erase($admin, $tokyo);
        expect(fn() => $otherVault->resolve($admin, $tokyo))
            ->toThrow(VaultException::class)
            ->and((int) $pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
            ->toBe(2)
            ->and((int) $pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
            ->toBe(2);
    } finally {
        foreach (array_reverse($createdTables) as $table) {
            $pdo->exec("DROP TABLE {$table}");
        }
    }
});
