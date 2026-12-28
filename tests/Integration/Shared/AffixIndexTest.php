<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;

beforeEach(function (): void {
    $this->database->migrateIndexes($this->pdo);
    $this->schema = new Schema('address', ['city' => false, 'phone' => true], 'city', blindIndexes: [
        SearchIndex::exact('city'),
        SearchIndex::suffix('city', [2, 4]),
        SearchIndex::prefix('city', [1, 3, 2]),
        SearchIndex::suffix('phone', [2]),
    ]);
    $this->store = vault_store($this->pdo, $this->schema);
    $this->writer = new Vault($this->store, $this->schema, address_authorizer(), address_keys());
    $this->search = new VaultSearch($this->store, $this->schema, address_authorizer(), address_keys());
})->with('databases');

it('chooses the longest usable index and verifies the entire query on both ends', function (
    string $_database,
    string $method,
    string $query,
    int $expectedReads,
): void {
    foreach (['田中太郎', '田中次郎', '田中太一', '山本太郎'] as $city) {
        $this->writer->issue($this->admin, ['city' => $city, 'phone' => null]);
    }
    $reads = 0;
    $keys = address_keys(static function () use (&$reads): void {
        ++$reads;
    });
    $search = new VaultSearch($this->store, $this->schema, address_authorizer(), $keys);
    $results = iterator_to_array($search->$method($this->admin, 'city', $query));
    expect($results)
        ->toHaveCount(1)
        ->and($results[0]->reference()->value)
        ->toBe('田中太郎')
        ->and($results[0]->read('city'))
        ->toBe($results[0]->reference())
        ->and($reads)
        ->toBe($expectedReads);
})->with([
    'full value' => ['searchExact', '田中太郎', 1],
    '3 of 4 from start' => ['searchPrefix', '田中太郎', 2],
    '2 of 3 from end' => ['searchSuffix', '中太郎', 2],
    '4 of 4 from end' => ['searchSuffix', '田中太郎', 1],
])->group('Azukari.Search.AffixIndex');

it('matches unnormalized code points, including partial emoji and combining sequences', function (): void {
    $this->writer->issue($this->admin, ['city' => "👍🏻e\u{0301}", 'phone' => '1234']);
    $this->writer->issue($this->admin, ['city' => '👍🏽é', 'phone' => '0034']);
    $admin = $this->admin;
    expect(iterator_count($this->search->searchPrefix($admin, 'city', '👍')))
        ->toBe(2)
        ->and(iterator_count($this->search->searchPrefix($admin, 'city', '👍🏻')))
        ->toBe(1)
        ->and(iterator_count($this->search->searchSuffix($admin, 'city', "e\u{0301}")))
        ->toBe(1)
        ->and(iterator_count($this->search->searchPrefix($admin, 'city', '👍🏻é')))
        ->toBe(0)
        ->and(iterator_count($this->search->searchSuffix($admin, 'phone', '34')))
        ->toBe(2)
        ->and(iterator_count($this->search->searchSuffix($admin, 'phone', '034')))
        ->toBe(1)
        ->and(iterator_count($this->search->searchSuffix($admin, 'phone', '134')))
        ->toBe(0);
})->group('Azukari.Search.AffixIndex');

it('skips a null field even when a suffix tag points to it', function (): void {
    $this->writer->issue($this->admin, ['city' => '東京', 'phone' => null]);
    $id = $this->pdo->query('SELECT id FROM vault_tokens')->fetchColumn();
    $this->writer->issue($this->admin, ['city' => '大阪', 'phone' => '1234']);
    // A tag collision must not let the null candidate interrupt a valid match.
    $this->pdo
        ->prepare(
            'INSERT INTO vault_blind_indexes (tag, vault_id) SELECT tag, ? FROM vault_blind_indexes WHERE vault_id <> ?',
        )
        ->execute([$id, $id]);

    $matches = iterator_to_array($this->search->searchSuffix($this->admin, 'phone', '34'));
    expect($matches)->toHaveCount(1)->and($matches[0]->reference()->value)->toBe('大阪');
})->group('Azukari.Search.AffixIndex');

it('rejects unusable queries on iteration even without records', function (): void {
    foreach ([
        ['searchPrefix', 'city',    ''],
        ['searchSuffix', 'phone',   ''],
        ['searchSuffix', 'phone',   '4'],
        ['searchSuffix', 'city',    '😀'],
        ['searchPrefix', 'city',    "Tokyo\xff"],
        ['searchSuffix', 'city',    "\xffTokyo"],
        ['searchPrefix', 'phone',   '12'],
        ['searchExact',  'phone',   '1234'],
        ['searchSuffix', 'missing', '34'],
    ] as [$method, $field, $query]) {
        $results = $this->search->$method($this->admin, $field, $query);
        expect($results->rewind(...))->toThrow(VaultException::class);
    }
})->group('Azukari.Search.AffixIndex', 'Azukari.Search.StreamingSearch');

it('authorizes a prefix independently of disclosure of the matching reference', function (): void {
    $this->writer->issue($this->admin, ['city' => 'Tokyo', 'phone' => '1234']);
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy
        ->method('authorize')
        ->willReturnCallback(static fn(AccessRequest $request) => match ($request->operation) {
            Operation::Search => new AccessDecision(true, ['city' => Disclosure::Full]),
            Operation::Resolve => new AccessDecision(true, ['phone' => Disclosure::Full]),
            default => new AccessDecision(false),
        });
    $search = new VaultSearch($this->store, $this->schema, $policy, address_keys());
    [$match] = iterator_to_array($search->searchPrefix($this->admin, 'city', 'Tok'));
    expect($match->reference()->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($match->read('phone')->value)
        ->toBe('1234')
        ->and(fn() => iterator_count($search->searchSuffix($this->admin, 'phone', '34')))
        ->toThrow(VaultException::class);
})->group('Azukari.Authorization.CanSearch', 'Azukari.Record.ReferenceKey');
