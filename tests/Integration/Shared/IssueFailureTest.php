<?php

declare(strict_types=1);

use Azukari\Core\Cryptography\BlindIndexKeyProvider;
use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Storage\BlindIndexStore;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;
use PHPUnit\Framework\MockObject\Stub;

beforeEach()->with('databases');

function trace_issue_writes(
    BlindIndexStore&Stub $store,
    BlindIndexStore $pdoStore,
    Closure $call,
    string $failure,
): void {
    $store->method('schemaName')->willReturn($pdoStore->schemaName());
    $store->method('requireOutsideTransaction')->willReturnCallback($pdoStore->requireOutsideTransaction(...));
    $store
        ->method('reserveEncryptionAttempt')
        ->willReturnCallback(static function (string $key) use ($call, $pdoStore): void {
            $call('reserve');
            $pdoStore->reserveEncryptionAttempt($key);
        });
    $store
        ->method('insert')
        ->willReturnCallback(static function (string $id, string $hash, string $key, array $payload, array $tags) use (
            $call,
            $pdoStore,
            $failure,
        ): void {
            $call('insert');
            // Fail the last INSERT after token, payload and both tags have been written.
            if ($failure === 'duplicate tag') {
                $tags[] = $tags[0];
            }
            $pdoStore->insert($id, $hash, $key, $payload, $tags);
        });
}

it('stops at the failing issue stage and retains only a committed reservation', function (
    string $_database,
    string $failure,
    int $steps,
    int $attempts,
): void {
    $trace = [];
    $call = static function (string $stage, mixed $value = null) use ($failure, &$trace): mixed {
        $trace[] = $stage;
        if ($stage === $failure) {
            throw new RuntimeException($stage);
        }
        return $value;
    };

    // The data key version is included in JSON associated data after reservation.
    $version = $failure === 'associated data' ? "\xFF" : 'data-1';
    $original = address_keys();
    $keys = $this->createStub(BlindIndexKeyProvider::class);
    $keys->method('activeTokenKeyVersion')->willReturn($original->activeTokenKeyVersion());
    $keys->method('tokenKey')->willReturnCallback(static fn(string $v) => $call('token key', $original->tokenKey($v)));
    $keys->method('activeDataKeyVersion')->willReturn($version);
    $keys->method('dataKey')->willReturnCallback(static fn(string $v) => $call('data key', $original->dataKey($v)));
    $keys->method('indexKey')->willReturnCallback(static fn() => $call(
        'index key',
        $failure === 'tag' ? 'short' : $original->indexKey(),
    ));
    $cipher = $this->createStub(PayloadCipher::class);
    $cipher->method('formatVersion')->willReturnCallback(static fn() => $call('format', value: 1));
    $cipher->method('encrypt')->willReturnCallback(static fn() => $call('encrypt', value: 'opaque'));

    $this->database->migrateIndexes($this->pdo);
    $observer = $this->database->connect();
    $schema = indexed_schema();
    $store = $this->createStub(BlindIndexStore::class);
    trace_issue_writes($store, vault_store($this->pdo, $schema), $call, $failure);
    $writer = new Vault($store, $schema, address_authorizer(), $keys, $cipher);
    $city = $failure === 'encoding' ? "\xFF" : '東京';
    expect(fn() => $writer->issue($this->admin, [
        'city' => $city,
        'building' => '本館',
    ]))->toThrow(VaultException::class);
    $sequence = ['token key', 'data key', 'format', 'reserve', 'encrypt', 'index key', 'insert'];
    expect($trace)->toBe(array_slice($sequence, offset: 0, length: $steps));
    $usage = $observer
        ->query('SELECT key_version, attempts FROM vault_encryption_usage')
        ->fetchAll(PDO::FETCH_KEY_PAIR);
    expect($usage)->toBe($attempts === 0 ? [] : [$version => $attempts]);
    foreach (['vault_tokens', 'address_vault', 'vault_blind_indexes'] as $table) {
        expect((int) $observer->query("SELECT COUNT(*) FROM {$table}")->fetchColumn())->toBe(0);
    }
})->with([
    ['encoding',        0, 0],
    ['token key',       1, 0],
    ['data key',        2, 0],
    ['format',          3, 0],
    ['reserve',         4, 0],
    ['associated data', 4, 1],
    ['encrypt',         5, 1],
    ['index key',       6, 1],
    ['tag',             6, 1],
    ['duplicate tag',   7, 1],
])->group('Azukari.Vault.IssueFailure');

function fail_indexed_issue(
    BlindIndexStore&Stub $failing,
    BlindIndexStore $store,
    PayloadCipher&Stub $attempt,
    string $failure,
): void {
    $call = static function (string $stage) use ($failure): void {
        if ($stage === $failure) {
            throw new RuntimeException($stage);
        }
    };
    trace_issue_writes($failing, $store, $call, $failure);
    $cipher = alternate_payload_cipher();
    $attempt->method('formatVersion')->willReturn($cipher->formatVersion());
    $attempt
        ->method('encrypt')
        ->willReturnCallback(static function (...$args) use ($call, $cipher): string {
            $call('encrypt');
            return $cipher->encrypt(...$args);
        });
}

it('publishes new versions and search entries only on commit without changing earlier records', function (
    string $_database,
    string $failure,
    int $charged,
): void {
    $this->database->migrateIndexes($this->pdo);
    $old = indexed_vault($this->pdo)->issue($this->admin, ['city' => '東京', 'building' => '本館']);
    $observer = $this->database->connect();
    $rows = static fn(): array => [
        $observer->query('SELECT * FROM vault_tokens')->fetchAll(PDO::FETCH_ASSOC),
        $observer->query('SELECT * FROM address_vault')->fetchAll(PDO::FETCH_ASSOC),
        $observer->query('SELECT * FROM vault_blind_indexes ORDER BY tag')->fetchAll(PDO::FETCH_ASSOC),
    ];
    $before = $rows();
    $assertOldVisible = function () use ($observer, $old): void {
        $matches = iterator_to_array(indexed_vault_search($observer)->searchExact($this->admin, 'city', '東京'));
        expect(indexed_vault($observer)->resolve($this->admin, $old)->read('city')->value)
            ->toBe('東京')
            ->and($matches)
            ->toHaveCount(1)
            ->and($matches[0]->read('building')->value)
            ->toBe('本館');
    };
    $usage = static fn(): array => $observer
        ->query('SELECT key_version, attempts FROM vault_encryption_usage ORDER BY key_version')
        ->fetchAll(PDO::FETCH_KEY_PAIR);

    $original = address_keys();
    $keys = $this->createStub(BlindIndexKeyProvider::class);
    $keys->method('activeTokenKeyVersion')->willReturn($original->activeTokenKeyVersion());
    $keys->method('tokenKey')->willReturnCallback($original->tokenKey(...));
    $keys->method('indexKey')->willReturnCallback($original->indexKey(...));
    $keys->method('activeDataKeyVersion')->willReturn('data-2');
    $keys->method('dataKey')->willReturnMap([['data-2', str_repeat('n', times: 32)]]);
    $schema = indexed_schema();
    $store = vault_store($this->pdo, $schema);
    $failing = $this->createStub(BlindIndexStore::class);
    $attempt = $this->createStub(PayloadCipher::class);
    fail_indexed_issue($failing, $store, $attempt, $failure);
    $cipher = alternate_payload_cipher();
    $writer = new Vault($failing, $schema, address_authorizer(), $keys, $attempt);
    $input = ['city' => '大阪', 'building' => '別館'];
    $other = vault_store($observer, $schema);
    $reader = new Vault($other, $schema, address_authorizer(), $keys, $cipher);
    $search = new VaultSearch($other, $schema, address_authorizer(), $keys, $cipher);

    expect(fn() => $writer->issue($this->admin, $input))
        ->toThrow(VaultException::class)
        ->and($rows())
        ->toBe($before)
        ->and($usage())
        ->toBe(array_filter(['data-1' => 1, 'data-2' => $charged]))
        ->and(iterator_to_array($search->searchExact($this->admin, 'city', '大阪')))
        ->toBe([]);
    $assertOldVisible();

    $new = new Vault($store, $schema, address_authorizer(), $keys, $cipher)->issue($this->admin, $input);
    $versions = $observer
        ->query('SELECT key_version, format_version FROM address_vault ORDER BY key_version')
        ->fetchAll(PDO::FETCH_KEY_PAIR);
    expect($usage())
        ->toBe(['data-1' => 1, 'data-2' => $charged + 1])
        ->and($versions)
        ->toBe(['data-1' => 1, 'data-2' => 2])
        ->and($reader->resolve($this->admin, $new)->read('city')->value)
        ->toBe('大阪')
        ->and($search->searchExact($this->admin, 'city', '大阪')->current()->read('building')->value)
        ->toBe('別館');
    $assertOldVisible();
})->with([['reserve', 0], ['encrypt', 1], ['duplicate tag', 1]])->group('Azukari.Vault.IssueConsistency');
