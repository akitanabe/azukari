<?php

declare(strict_types=1);

use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\DisclosureValue;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Record\ValueState;
use Azukari\Core\VaultException;

it('requires each exact index to name a distinct schema field', function (array $indexes): void {
    expect(fn() => new Schema('address', ['city' => false], referenceKey: null, blindIndexes: $indexes))
        ->toThrow(VaultException::class);
})->with([
    'unknown field' => [[SearchIndex::exact('country')]],
    'duplicate field' => [[SearchIndex::exact('city'), SearchIndex::exact('city')]],
])->group('Azukari.Record.SchemaValidity');

it('normalizes fields in schema order and preserves explicit nulls', function (): void {
    $schema = new Schema('address', ['city' => false, 'building' => true], referenceKey: null);

    expect($schema->normalize(['building' => null, 'city' => '東京']))->toBe(['city' => '東京', 'building' => null]);
})->group('Azukari.Record.Normalize');

it('rejects invalid input at issuance', function (mixed $input): void {
    $schema = new Schema('address', ['city' => false, 'building' => true], referenceKey: null);

    expect(fn() => $schema->normalize($input))->toThrow(VaultException::class);
})->with([
    'non-array' => ['東京'],
    'missing nullable field' => [['city' => '東京']],
    'unknown field' => [['city' => '東京', 'building' => null, 'country' => '日本']],
    'null in a required field' => [['city' => null, 'building' => null]],
    'non-string value' => [['city' => '東京', 'building' => 123]],
])->group('Azukari.Record.Normalize');

it('distinguishes missing fields from explicit nulls on disclosure', function (Disclosure $permission): void {
    $schema = new Schema('address', ['building' => true], referenceKey: null, masks: [
        'building' => static fn(string $value): string => '***',
    ]);
    $permissions = ['building' => $permission];

    expect($schema->disclose([], $permissions)['building'])
        ->toEqual(new DisclosureValue($permission, ValueState::Missing))
        ->and($schema->disclose(['building' => null], $permissions)['building'])
        ->toEqual(new DisclosureValue($permission, ValueState::Present));
})->with([Disclosure::Full, Disclosure::Masked])->group('Azukari.Record.DiscloseField');

it('applies the configured mask only for masked disclosure', function (): void {
    $schema = new Schema('address', ['city' => false], referenceKey: null, masks: [
        'city' => static fn(string $value): string => $value[0] . '***',
    ]);
    $payload = ['city' => 'Tokyo'];

    expect($schema->disclose($payload, ['city' => Disclosure::Masked])['city'])
        ->toEqual(new DisclosureValue(Disclosure::Masked, ValueState::Present, 'T***'))
        ->and($schema->disclose($payload, ['city' => Disclosure::Full])['city'])
        ->toEqual(new DisclosureValue(Disclosure::Full, ValueState::Present, 'Tokyo'));
})->group('Azukari.Record.DiscloseField');

it('hides both value and presence when disclosure is denied', function (array $permissions): void {
    $schema = new Schema('address', ['city' => true], referenceKey: null);
    $denied = new DisclosureValue(Disclosure::Denied, ValueState::Unavailable);

    expect($schema->disclose(['city' => '東京'], $permissions)['city'])
        ->toEqual($denied)
        ->and($schema->disclose(['city' => null], $permissions)['city'])
        ->toEqual($denied)
        ->and($schema->disclose([], $permissions)['city'])
        ->toEqual($denied);
})->with([
    'implicit denial' => [[]],
    'explicit denial' => [['city' => Disclosure::Denied]],
    'no mask configured' => [['city' => Disclosure::Masked]],
])->group('Azukari.Record.EffectiveDisclosure', 'Azukari.Record.DiscloseField');

it('rejects invalid schema names', function (string $name): void {
    expect(fn() => new Schema($name, ['city' => false], referenceKey: null))->toThrow(VaultException::class);
})->with([
    'empty' => '',
    'leading digit' => '1address',
    'uppercase' => 'Address',
    'separator' => 'home-address',
    'trailing newline' => "address\n",
])->group('Azukari.Record.SchemaValidity');

it('preserves empty strings and zero strings on disclosure', function (): void {
    $schema = new Schema('address_v2', ['city' => false, 'building' => true], referenceKey: null);
    $values = $schema->disclose(['city' => '', 'building' => '0'], [
        'city' => Disclosure::Full,
        'building' => Disclosure::Full,
    ]);

    expect($values['city'])
        ->toEqual(new DisclosureValue(Disclosure::Full, ValueState::Present, ''))
        ->and($values['building'])
        ->toEqual(new DisclosureValue(Disclosure::Full, ValueState::Present, '0'));
})->group('Azukari.Record.DiscloseField');
