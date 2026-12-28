<?php

declare(strict_types=1);

use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Record\ValueState;
use Azukari\Core\VaultException;

it('accepts distinct indexes on declared fields in any order', function (string $name, array $indexes): void {
    $schema = new Schema($name, ['city' => false, 'building' => true], referenceKey: null, blindIndexes: $indexes);

    expect($schema->blindIndexes)->toBe($indexes);
})->with([
    'no index' => ['a', []],
    'subset' => ['address', [SearchIndex::exact('building')]],
    'reverse order' => ['a_z09', [SearchIndex::exact('building'), SearchIndex::exact('city')]],
])->group('Azukari.Record.SchemaValidity');

it('rejects invalid schema names and unknown or repeated indexes', function (string $name, array $indexes): void {
    expect(fn() => new Schema($name, ['city' => false, 'building' => true], referenceKey: null, blindIndexes: $indexes))
        ->toThrow(VaultException::class);
})->with([
    'empty name' => ['', []],
    'leading digit' => ['1a', []],
    'leading underscore' => ['_a', []],
    'uppercase' => ['aB', []],
    'punctuation' => ['a-b', []],
    'non-ASCII' => ['a市', []],
    'trailing newline' => ["a\n", []],
    'unknown' => ['address', [SearchIndex::exact('city'), SearchIndex::exact('street')]],
    'repeated' => ['address', [SearchIndex::exact('city'), SearchIndex::exact('city')]],
])->group('Azukari.Record.SchemaValidity');

it('rejects empty field lists and invalid field names', function (array $fields, array $indexes): void {
    expect(fn() => new Schema('address', $fields, referenceKey: null, blindIndexes: $indexes))
        ->toThrow(VaultException::class);
})->with([
    'empty schema' => [[], []],
    'integer key' => [['city' => false, 7 => true], []],
    'numeric key converted to integer' => [['0' => false], [SearchIndex::exact('0')]],
    'leading NUL' => [["\0city" => false], []],
    'indexed leading NUL' => [["\0city" => false], [SearchIndex::exact("\0city")]],
    'invalid UTF-8' => [["city\xFF" => true], []],
    'indexed invalid UTF-8' => [["city\xFF" => true], [SearchIndex::exact("city\xFF")]],
])->group('Azukari.Record.SchemaValidity');

it('preserves strings and permitted nulls on issue and disclosure', function (array $nullable, ?string $value): void {
    $schema = new Schema('address', $nullable, referenceKey: null);
    $input = ['building' => $value];

    expect($schema->normalize($input))
        ->toBe($input)
        ->and($schema->disclose($input, ['building' => Disclosure::Full])['building']->value)
        ->toBe($value);
})->with([
    'required empty string' => [['building' => false], ''],
    'nullable string' => [['building' => true], '0'],
    'nullable null' => [['building' => true], null],
])->group('Azukari.Record.FieldValidation');

it('rejects invalid values even if the field is hidden', function (array $nullable, mixed $value): void {
    $schema = new Schema('address', $nullable, referenceKey: null);
    $input = ['building' => $value];

    expect(fn() => $schema->normalize($input))
        ->toThrow(VaultException::class)
        ->and(fn() => $schema->disclose($input, []))
        ->toThrow(VaultException::class);
})->with([
    'required null' => [['building' => false], null],
    'required integer' => [['building' => false], 0],
    'nullable integer' => [['building' => true], 0],
    'nullable boolean' => [['building' => true], false],
    'nullable array' => [['building' => true], []],
])->group('Azukari.Record.FieldValidation');

it('normalizes every field in schema order', function (): void {
    $schema = new Schema('address', ['city' => false, 'building' => true], referenceKey: null);

    expect($schema->normalize(['building' => null, 'city' => '東京']))->toBe(['city' => '東京', 'building' => null]);
})->group('Azukari.Record.Normalize');

it('rejects incomplete, unrelated or non-array issuance input', function (mixed $input): void {
    $schema = new Schema('address', ['city' => false, 'building' => true], referenceKey: null);

    expect(fn() => $schema->normalize($input))->toThrow(VaultException::class);
})->with([
    'non-array' => ['東京'],
    'empty' => [[]],
    'missing nullable' => [['city' => '東京']],
    'unknown instead of nullable' => [['city' => '東京', 'street' => '']],
    'extra field' => [['city' => '東京', 'building' => null, 'street' => '']],
])->group('Azukari.Record.Normalize');

it('rejects unknown stored fields before disclosure', function (): void {
    $schema = new Schema('address', ['city' => false], referenceKey: null);

    expect(fn() => $schema->disclose(['city' => '東京', 'building' => null], []))->toThrow(VaultException::class);
})->group('Azukari.Record.Normalize');

it('projects the entire current schema in order without revealing denied fields', function (array $hidden): void {
    $schema = new Schema(
        'address',
        ['city' => false, 'street' => true, 'building' => true, 'postal_code' => false],
        referenceKey: null,
        masks: ['postal_code' => static fn(string $value): string => substr($value, offset: 0, length: 3) . '-****'],
    );
    $permissions = [
        'city' => Disclosure::Full,
        'building' => Disclosure::Full,
        'postal_code' => Disclosure::Masked,
        'extra' => Disclosure::Full,
    ];
    $out = $schema->disclose($hidden + ['postal_code' => '100-0001', 'city' => '東京'], $permissions);

    expect(array_keys($out))
        ->toBe(['city', 'street', 'building', 'postal_code'])
        ->and($out['city']->value)
        ->toBe('東京')
        ->and($out['street']->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($out['street']->state)
        ->toBe(ValueState::Unavailable)
        ->and($out['street']->value)
        ->toBeNull()
        ->and($out['building']->state)
        ->toBe(ValueState::Missing)
        ->and($out['postal_code']->value)
        ->toBe('100-****');
})->with([
    'hidden missing' => [[]],
    'hidden null' => [['street' => null]],
    'hidden value' => [['street' => '大手町']],
])->group('Azukari.Record.DiscloseRecord');
