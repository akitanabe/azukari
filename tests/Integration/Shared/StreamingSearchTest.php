<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\TokenAnchorAuthorizer;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\TokenAnchorManager;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;

beforeEach(function (): void {
    $this->database->migrateIndexes($this->pdo);
    $this->database->migrateAnchors($this->pdo);
    $this->schema = new Schema('address', ['city' => false], 'city', blindIndexes: [
        SearchIndex::exact('city'),
        SearchIndex::prefix('city', [1]),
        SearchIndex::suffix('city', [1]),
    ]);
    $this->store = vault_store($this->pdo, $this->schema);
    $this->search = new VaultSearch($this->store, $this->schema, address_authorizer(), address_keys());
    $policy = $this->createStub(TokenAnchorAuthorizer::class);
    $policy->method('authorizeAnchor')->willReturn(true);
    $other = $this->database->connect();
    $this->anchors = new TokenAnchorManager(vault_store($other, $this->schema), $policy, address_keys());
    $this->writer = anchored_vault($other, $this->schema, $policy);
})->with('databases');

it('defers policy calls and does not decrypt past an early break', function (string $_database, string $method): void {
    $policy = $this->createStub(VaultAuthorizer::class);
    $calls = 0;
    $policy
        ->method('authorize')
        ->willReturnCallback(static function (AccessRequest $request) use (&$calls) {
            ++$calls;
            return address_authorizer()->authorize($request);
        });
    $reads = 0;
    $keys = address_keys(static function () use (&$reads): void {
        ++$reads;
    });
    $search = new VaultSearch($this->store, $this->schema, $policy, $keys);
    $this->writer->issue($this->admin, ['city' => '東京']);
    $this->writer->issue($this->admin, ['city' => '東京']);
    $results = $search->$method($this->admin, 'city', '東京');
    expect($results)->toBeInstanceOf(Generator::class)->and($calls)->toBe(0);
    foreach ($results as $record) {
        if ($record->reference()->value === '東京') {
            break;
        }
    }
    expect($results->valid())->toBeTrue()->and($calls)->toBe(3)->and($reads)->toBe(1);
})->with(['searchExact', 'searchPrefix', 'searchSuffix'])->group('Azukari.Search.StreamingSearch');

it('keeps the yielded prefix and stops at the first failed decryption', function (): void {
    foreach (['Tokyo', 'Toledo', 'Toronto'] as $city) {
        $this->writer->issue($this->admin, ['city' => $city]);
    }
    $id = $this->pdo->query('SELECT id FROM vault_tokens ORDER BY id LIMIT 1 OFFSET 1')->fetchColumn();
    $this->pdo->prepare("UPDATE address_vault SET payload = X'00' WHERE vault_id = ?")->execute([$id]);
    $results = $this->search->searchPrefix($this->admin, 'city', 'To');
    $held = $results->current();
    expect($results->next(...))
        ->toThrow(VaultException::class)
        ->and($results->valid())
        ->toBeFalse()
        ->and($held->reference()->value)
        ->toStartWith('To');
})->group('Azukari.Search.StreamingSearch');

it('sees individual and anchor revocations between generator creation and iteration', function (): void {
    $a = $this->anchors->create($this->admin);
    $b = $this->anchors->create($this->admin);
    $token = $this->writer->issue($this->admin, ['city' => '西京']);
    $this->writer->issueWithAnchor($this->admin, $a, ['city' => '北京']);
    $this->writer->issueWithAnchor($this->admin, $b, ['city' => '東京']);
    $results = $this->search->searchSuffix($this->admin, 'city', '京');
    $this->writer->revoke($this->admin, $token);
    $this->anchors->revoke($this->admin, $a);
    $matches = iterator_to_array($results);
    expect($matches)->toHaveCount(1)->and($matches[0]->reference()->value)->toBe('東京');
})->group('Azukari.Search.StreamingSearch', 'Azukari.Vault.TokenAnchor');

it('continues by internal ID and observes revocation only on subsequent database reads', function (
    string $_database,
    string $scope,
): void {
    $anchor = $this->anchors->create($this->admin);
    $tokens = [];
    for ($i = 0; $i < 101; ++$i) {
        $tokens['Tokyo' . $i] = $this->writer->issueWithAnchor($this->admin, $anchor, ['city' => 'Tokyo' . $i]);
    }
    $find = fn() => $this->search->searchPrefix($this->admin, 'city', 'Tok');
    $all = iterator_to_array($find());
    $cities = array_map(static fn($record) => $record->reference()->value, $all);
    expect($cities)->toHaveCount(101)->and(array_unique($cities))->toHaveCount(101);

    $guarded = $find();
    $guarded->rewind();
    $this->pdo->beginTransaction();
    try {
        expect(fn() => iterator_count($guarded))->toThrow(VaultException::class);
    } finally {
        $this->pdo->rollBack();
    }

    $pending = $find();
    $held = $pending->current();
    if ($scope === 'anchor') {
        $this->anchors->revoke($this->admin, $anchor);
        expect(iterator_count($find()))->toBe(0);
    }
    if ($scope === 'token') {
        $this->writer->revoke($this->admin, $tokens[$cities[1]]);
        $this->writer->revoke($this->admin, $tokens[$cities[100]]);
        expect(iterator_count($find()))->toBe(99);
    }
    expect(iterator_count($pending))->toBe(100)->and($held->reference()->value)->toBe($all[0]->reference()->value);
})->with(['token', 'anchor'])->group('Azukari.Search.StreamingSearch', 'Azukari.Storage.ReadSnapshot');
