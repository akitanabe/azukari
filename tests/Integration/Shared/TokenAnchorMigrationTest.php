<?php

declare(strict_types=1);

use Azukari\Core\Authorization\TokenAnchorAuthorizer;
use Azukari\Core\TokenAnchorManager;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;

beforeEach()->with('databases');

it('preserves pre-migration standalone data and applies revocation to new bindings', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $data = ['city' => '東京', 'building' => '旧館'];
    $original = indexed_vault($this->pdo)->issue($this->admin, $data);
    $this->database->migrateAnchors($this->pdo);
    expect($this->pdo->query('SELECT anchor_id FROM vault_tokens')->fetchColumn())->toBeNull();

    $policy = $this->createStub(TokenAnchorAuthorizer::class);
    $policy->method('authorizeAnchor')->willReturn(true);
    $schema = indexed_schema();
    $store = vault_store($this->pdo, $schema);
    $writer = new Vault($store, $schema, combined_authorizer($policy), address_keys());
    $anchors = new TokenAnchorManager($store, $policy, address_keys());
    $anchor = $anchors->create($this->admin);
    $new = $writer->issueWithAnchor($this->admin, $anchor, ['building' => '新館'] + $data);
    $anchors->revoke($this->admin, $anchor);

    $other = $this->database->connect();
    $reader = indexed_vault($other);
    $matches = iterator_to_array(indexed_vault_search($other)->searchExact($this->admin, 'city', '東京'));
    expect($reader->resolve($this->admin, $original)->read('building')->value)
        ->toBe('旧館')
        ->and(fn() => $reader->resolve($this->admin, $new))
        ->toThrow(VaultException::class)
        ->and($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read('building')->value)
        ->toBe('旧館');
})->group('Azukari.Vault.TokenAnchor');
