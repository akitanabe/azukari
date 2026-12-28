<?php

declare(strict_types=1);

use Azukari\Core\Cryptography\BlindIndex;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\VaultException;

it('indexes empty strings but skips null and unconfigured fields', function (): void {
    $key = str_repeat('i', times: 32);
    $schema = new Schema(
        'address',
        ['city' => false, 'building' => true, 'street' => false],
        referenceKey: null,
        blindIndexes: [SearchIndex::exact('building'), SearchIndex::exact('city')],
    );

    expect(BlindIndex::tags($key, $schema, [
        'city' => '',
        'building' => null,
        'street' => '東京',
    ]))->toBe([BlindIndex::tag($key, 'address', 'city', '')]);
})->group('Azukari.Search.IndexSelection');

it('separates exact matches by key, schema, field and value bytes', function (): void {
    $key = str_repeat('i', times: 32);
    $tag = BlindIndex::tag($key, 'address', 'city', 'Tokyo');

    expect([
        BlindIndex::tag(str_repeat('j', times: 32), 'address', 'city', 'Tokyo'),
        BlindIndex::tag($key, 'office', 'city', 'Tokyo'),
        BlindIndex::tag($key, 'address', 'building', 'Tokyo'),
        BlindIndex::tag($key, 'address', 'city', 'tokyo'),
        BlindIndex::tag($key, 'address', 'city', 'Tokyo '),
    ])
        ->not
        ->toContain($tag);
});

it('rejects index keys of the wrong byte length', function (int $length): void {
    expect(fn() => BlindIndex::tag(str_repeat('i', $length), 'address', 'city', '東京'))
        ->toThrow(VaultException::class);
})->with([31, 33]);
