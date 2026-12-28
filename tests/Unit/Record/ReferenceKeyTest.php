<?php

declare(strict_types=1);

use Azukari\Core\Record\Schema;
use Azukari\Core\VaultException;

it('requires an explicit reference key decision', function (): void {
    expect(fn() => new Schema('member', ['member_id' => false]))->toThrow(ArgumentCountError::class);
})->group('Azukari.Record.ReferenceKey');

it('accepts only a declared non-nullable field as the reference key', function (string $field): void {
    expect(fn() => new Schema('member', ['member_id' => false, 'alias' => true], referenceKey: $field))
        ->toThrow(VaultException::class);
})->with(['unknown', 'alias', ''])->group('Azukari.Record.ReferenceKey');

it('distinguishes an empty field name from a disabled reference key', function (): void {
    $schema = new Schema('member', ['' => false], referenceKey: '');

    expect($schema->referenceKey)->toBe('')->and($schema->blindIndexes)->toBe([]);
})->group('Azukari.Record.ReferenceKey');

it('keeps schema and payload checks when the reference key is disabled', function (): void {
    $schema = new Schema('member', ['phone' => false], referenceKey: null);

    expect($schema->referenceKey)
        ->toBeNull()
        ->and(fn() => $schema->normalize([]))
        ->toThrow(VaultException::class)
        ->and(fn() => new Schema('member', [], referenceKey: null))
        ->toThrow(VaultException::class);
})->group('Azukari.Record.ReferenceKey');
