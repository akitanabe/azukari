<?php

declare(strict_types=1);

use Azukari\Core\Storage\BlindIndexStore;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;

beforeEach(function (): void {
    $this->database->migrateIndexes($this->pdo);
    $this->indexed = indexed_vault($this->pdo);
    $this->other = $this->database->connect();
    $this->search = indexed_vault_search($this->other);
    $this->token = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => '本館']);
})->with('databases');

it('charges one attempt and exposes the committed record through both lookup and search', function (): void {
    $matches = iterator_to_array($this->search->searchExact($this->admin, 'city', '東京'));

    expect((int) $this->other->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(1)
        ->and((int) $this->other->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
        ->toBe(2)
        ->and(indexed_vault($this->other)->resolve($this->admin, $this->token)->read('building')->value)
        ->toBe('本館')
        ->and($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read('building')->value)
        ->toBe('本館');
})->group('Azukari.Vault.IndexedIssue', 'Azukari.Vault.IssueConsistency', 'Azukari.Vault.StoredSearch');

it('retains only the reservation when a token hash is already taken', function (
    string $_database,
    string $state,
    int $expectedHits,
): void {
    if ($state === 'revoked') {
        $this->indexed->revoke($this->admin, $this->token);
    }
    if ($state === 'other version') {
        $this->pdo->exec("UPDATE vault_tokens SET token_key_version = 'token-2'");
    }
    if ($state === 'other schema') {
        $this->pdo->exec("UPDATE vault_tokens SET schema_name = 'other'");
    }
    $hash = $this->other->query('SELECT token_hash FROM vault_tokens')->fetchColumn();
    $rows = fn(): array => array_map(fn(string $table): array => $this->other
        ->query("SELECT * FROM {$table} ORDER BY 1")
        ->fetchAll(PDO::FETCH_ASSOC), ['vault_tokens', 'address_vault', 'vault_blind_indexes']);
    $before = $rows();

    // Force a duplicate at the real store's INSERT without relying on token generation.
    $schema = indexed_schema();
    $store = vault_store($this->pdo, $schema);
    $sqlState = null;
    $duplicate = $this->createMock(BlindIndexStore::class);
    $duplicate->method('schemaName')->willReturn($store->schemaName());
    $duplicate->method('requireOutsideTransaction')->willReturnCallback($store->requireOutsideTransaction(...));
    $duplicate->method('reserveEncryptionAttempt')->willReturnCallback($store->reserveEncryptionAttempt(...));
    $duplicate
        ->expects($this->once())
        ->method('insert')
        ->willReturnCallback(static function (
            string $id,
            string $_hash,
            string $version,
            array $payload,
            array $tags,
        ) use ($store, $hash, &$sqlState): void {
            try {
                $store->insert($id, $hash, $version, $payload, $tags);
            } catch (PDOException $failure) {
                $sqlState = $failure->getCode();
                throw $failure;
            }
        });
    $writer = new Vault($duplicate, $schema, address_authorizer(), address_keys());

    expect(fn() => $writer->issue($this->admin, ['city' => '大阪', 'building' => '別館']))
        ->toThrow(VaultException::class)
        ->and($sqlState)
        ->toBe('23000')
        ->and((int) $this->other->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(2)
        ->and($rows())
        ->toBe($before)
        ->and(iterator_to_array($this->search->searchExact($this->admin, 'city', '大阪')))
        ->toBe([])
        ->and(iterator_count($this->search->searchExact($this->admin, 'city', '東京')))
        ->toBe($expectedHits);

    $lookup = fn() => indexed_vault($this->other)->resolve($this->admin, $this->token);
    if ($state === 'active') {
        expect($lookup()->read('city')->value)->toBe('東京');
        return;
    }
    expect($lookup)->toThrow(VaultException::class);
})->with([['active', 1], ['revoked', 0], ['other version', 1], ['other schema', 0]])->group(
    'Azukari.Vault.IndexedIssue',
    'Azukari.Vault.IssueConsistency',
    'Azukari.Vault.TokenLookup',
);

it('keeps lookup, batch and search consistent across failed and committed writes', function (): void {
    $other = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => '別館']);
    $held = $this->indexed->resolveMany($this->admin, [$other, $this->token]);
    $this->indexed->revoke($this->admin, $this->token);
    expect(fn() => $this->indexed->issue($this->admin, ['city' => null, 'building' => null]))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->indexed->resolveMany($this->admin, [$other, $this->token, $other]))
        ->toThrow(VaultException::class);

    $matches = iterator_to_array($this->search->searchExact($this->admin, 'city', '東京'));
    expect($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read('building'))
        ->toEqual($this->indexed->resolve($this->admin, $other)->read('building'));

    $this->indexed->erase($this->admin, $other);
    $next = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => '新館']);
    $matches = iterator_to_array($this->search->searchExact($this->admin, 'city', '東京'));
    expect($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read('building')->value)
        ->toBe('新館')
        ->and($this->indexed->resolve($this->admin, $next)->read('building')->value)
        ->toBe('新館')
        ->and(fn() => $this->indexed->resolve($this->admin, $other))
        ->toThrow(VaultException::class)
        ->and($held[0]->read('building')->value)
        ->toBe('別館')
        ->and($held[1]->read('building')->value)
        ->toBe('本館')
        ->and((int) $this->other->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(3);
})->group('Azukari.Vault.History');
