<?php

declare(strict_types=1);

use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\ProtectedRecord;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\VaultRecordReader;
use Azukari\Core\VaultException;

beforeEach(function (): void {
    $this->cipher = $this->createStub(PayloadCipher::class);
    $this->cipher->method('formatVersion')->willReturn(1);
    $reader = new VaultRecordReader(
        new Schema('address', ['city' => false], referenceKey: null),
        address_keys(),
        $this->cipher,
    );
    $row = ['id' => 'record-id', 'payload' => 'encrypted', 'key_version' => 'data-1', 'format_version' => 1];
    $this->record = new ProtectedRecord($row, ['city' => Disclosure::Full], $reader);
});

it('rejects a field outside the schema', function (): void {
    $this->cipher->method('decrypt')->willReturn('{"city":"Tokyo"}');

    expect($this->record->read('city')->value)
        ->toBe('Tokyo')
        ->and(fn() => $this->record->read('unknown'))
        ->toThrow(VaultException::class);
})->group('Azukari.Record.ReaderLifecycle');

it('keeps both stored and disclosed data out of debug output and serialization', function (): void {
    $this->cipher->method('decrypt')->willReturn('{"city":"Tokyo"}');
    $this->record->read('city');

    $output = print_r($this->record, return: true);
    foreach (['Tokyo', 'encrypted', 'record-id'] as $sensitive) {
        expect($output)->not->toContain($sensitive);
    }
    expect(fn() => serialize($this->record))->toThrow(VaultException::class);
});

it('rejects malformed or incompatible decrypted records', function (string $plaintext): void {
    $this->cipher->method('decrypt')->willReturn($plaintext);

    expect(fn() => $this->record->read('city'))->toThrow(VaultException::class);
})->with([
    'invalid JSON' => '{',
    'array instead of object' => '[]',
    'scalar' => '"Tokyo"',
    'unknown field' => '{"city":"Tokyo","extra":"value"}',
    'invalid field type' => '{"city":42}',
    'unexpected null' => '{"city":null}',
])->group('Azukari.Record.PayloadValidation');

it('hides the cause of a decryption failure from callers', function (): void {
    $this->cipher->method('decrypt')->willThrowException(new RuntimeException('sensitive details'));

    try {
        $this->record->read('city');
        $this->fail('Expected the read to fail.');
    } catch (VaultException $error) {
        expect($error->getMessage())
            ->not->toBeEmpty()->and($error->getMessage())
            ->not->toContain('sensitive details')->and($error->getPrevious())->toBeNull();
    }
});
