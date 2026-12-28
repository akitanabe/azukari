<?php

declare(strict_types=1);

use Azukari\Core\Cryptography\BlindIndex;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\VaultException;

it('rejects invalid affix lengths', function (array $lengths): void {
    expect(fn() => SearchIndex::prefix('name', $lengths))
        ->toThrow(VaultException::class)
        ->and(fn() => SearchIndex::suffix('name', $lengths))
        ->toThrow(VaultException::class);
})->with([
    'none' => [[]],
    'zero' => [[0]],
    'negative' => [[-1]],
    'repeated' => [[2, 1, 2]],
    'string' => [['1']],
    'float' => [[1.5]],
    'boolean' => [[true]],
    'not a list' => [[2 => 1]],
])->group('Azukari.Search.AffixIndex');

it('rejects legacy, mixed, malformed, unknown or repeated index definitions', function (): void {
    $exact = SearchIndex::exact('name');
    $prefix = SearchIndex::prefix('name', [1]);
    foreach ([
        ['name'],
        [$exact, 'name'],
        [(object) ['field' => 'name', 'mode' => $exact->mode]],
        ['name' => $exact],
        [SearchIndex::suffix('other', [1])],
        [$prefix, SearchIndex::prefix('name', [2])],
    ] as $indexes) {
        expect(fn() => new Schema('member', ['name' => false], null, blindIndexes: $indexes))
            ->toThrow(VaultException::class);
    }
})->group('Azukari.Search.AffixIndex');

it('keeps persisted tag formats stable and separates affix tags by mode, schema, field, key and value', function (): void {
    $tags = static function (string $schema, string $field, string $value, string $key): array {
        $definition = new Schema($schema, [$field => false], null, blindIndexes: [
            SearchIndex::exact($field),
            SearchIndex::prefix($field, [1]),
            SearchIndex::suffix($field, [1]),
        ]);
        return BlindIndex::tags($key, $definition, [$field => $value]);
    };
    $key = str_repeat('i', times: 32);
    $base = $tags('member', field: 'name', value: '田', key: $key);
    expect($base)
        ->toBe([
            hash_hmac('sha256', json_encode(['member', 'name', '田']), $key),
            hash_hmac('sha256', json_encode(['member', 'name', 'Prefix', '田']), $key),
            hash_hmac('sha256', json_encode(['member', 'name', 'Suffix', '田']), $key),
        ])
        ->and(array_unique([
            ...$base,
            ...$tags('other', field: 'name', value: '田', key: $key),
            ...$tags('member', field: 'city', value: '田', key: $key),
            ...$tags('member', field: 'name', value: '山', key: $key),
            ...$tags('member', field: 'name', value: '田', key: str_repeat('j', times: 32)),
        ]))
        ->toHaveCount(15);
})->group('Azukari.Search.AffixIndex');

it('captures lengths by value and indexes only complete code point ranges', function (): void {
    $length = 2;
    $index = SearchIndex::prefix('name', [&$length, 4]);
    $length = 1;
    $schema = new Schema('member', ['name' => true], null, blindIndexes: [$index]);
    $tags = static fn(?string $value) => BlindIndex::tags(str_repeat('i', times: 32), $schema, ['name' => $value]);
    expect($tags(null))
        ->toBe([])
        ->and($tags(''))
        ->toBe([])
        ->and($tags('😀'))
        ->toBe([])
        ->and($tags('👍🏻'))
        ->toHaveCount(1)
        ->and($tags('👍🏻田'))
        ->toBe($tags('👍🏻'))
        ->and($tags('👍🏻田中'))
        ->toHaveCount(2);
})->group('Azukari.Search.AffixIndex', 'Azukari.Record.SchemaSnapshot');
