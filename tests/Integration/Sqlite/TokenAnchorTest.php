<?php

declare(strict_types=1);

use Azukari\Core\Authorization\TokenAnchorAuthorizer;
use Azukari\Core\TokenAnchorManager;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

beforeEach(function (): void {
    $this->database->migrateAnchors($this->pdo);
    $schema = AddressVault::schema();
    $store = vault_store($this->pdo, $schema);
    $policy = $this->createStub(TokenAnchorAuthorizer::class);
    $policy->method('authorizeAnchor')->willReturn(true);
    $this->anchors = new TokenAnchorManager($store, $policy, address_keys());
    $this->writer = new Vault($store, $schema, combined_authorizer($policy), address_keys());
});

it('checks bindings even with SQLite column and change reporting options', function (string $setting): void {
    $this->pdo->exec($setting);
    $anchor = $this->anchors->create($this->admin);
    $token = $this->writer->issueWithAnchor($this->admin, $anchor, sample_address());
    expect($this->vault->resolve($this->admin, $token)->read('city')->value)->toBe('千代田区');

    $this->anchors->revoke($this->admin, $anchor);
    expect(fn() => $this->vault->resolve($this->admin, $token))->toThrow(VaultException::class);
})->with([
    'PRAGMA count_changes = ON',
    'PRAGMA full_column_names = ON; PRAGMA short_column_names = OFF',
    'ALTER TABLE vault_tokens RENAME COLUMN anchor_id TO ANCHOR_ID',
])->group('Azukari.Vault.TokenAnchor', 'Azukari.Storage.SqliteSettings');

it('rejects invalid anchor metadata before making it available to a policy', function (string $column): void {
    $pdo = new PDO('sqlite::memory:');
    $pdo->exec('CREATE TABLE vault_token_anchors (id, anchor_hash, token_key_version, revoked_at)');
    $pdo->exec("INSERT INTO vault_token_anchors VALUES ('a', 'digest', 'token-1', NULL)");
    $store = vault_store($pdo, AddressVault::schema());
    expect($store->findAnchor('digest', 'token-1'))->toBe(['id' => 'a', 'revoked_at' => null]);
    $pdo->exec("UPDATE vault_token_anchors SET {$column} = 42");
    expect(fn() => $store->findAnchor('digest', 'token-1'))->toThrow(VaultException::class);
})->with(['id', 'revoked_at'])->group('Azukari.Storage.RowDecoding');
