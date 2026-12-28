<?php

declare(strict_types=1);

use Azukari\Core\Cryptography\OpenSslPayloadCipher;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\VaultRecordReader;
use Azukari\Core\VaultException;

it('round-trips binary payloads only with the original key and associated data', function (): void {
    $cipher = new OpenSslPayloadCipher();
    $key = str_repeat('k', times: 32);
    $plaintext = "\x00東京\xff";
    $payload = $cipher->encrypt($plaintext, $key, 'record-a');

    expect($cipher->decrypt($payload, $key, 'record-a'))
        ->toBe($plaintext)
        ->and(fn() => $cipher->decrypt($payload, $key, 'record-b'))
        ->toThrow(VaultException::class)
        ->and(fn() => $cipher->decrypt($payload, str_repeat('x', times: 32), 'record-a'))
        ->toThrow(VaultException::class);
});

it('rejects invalid key lengths on both encryption and decryption', function (int $length): void {
    $cipher = new OpenSslPayloadCipher();
    $payload = $cipher->encrypt('data', str_repeat('k', times: 32), 'record');
    $key = str_repeat('k', $length);

    expect(fn() => $cipher->encrypt('data', $key, 'record'))
        ->toThrow(VaultException::class)
        ->and(fn() => $cipher->decrypt($payload, $key, 'record'))
        ->toThrow(VaultException::class);
})->with([31, 33]);

it('rejects incomplete payloads', function (string $payload): void {
    $cipher = new OpenSslPayloadCipher();
    expect(fn() => $cipher->decrypt($payload, str_repeat('k', times: 32), 'record'))->toThrow(VaultException::class);
})->with([
    'empty' => '',
    'truncated header' => str_repeat('x', times: 27),
    'header only' => str_repeat('x', times: 28),
]);

it('reads a stored version one payload with its original record context', function (): void {
    $reader = new VaultRecordReader(
        new Schema('address', ['city' => false], referenceKey: null),
        address_keys(),
        new OpenSslPayloadCipher(),
    );
    // Captured once with the version 1 writer. Regenerating it in the test would hide format changes.
    $record = [
        'id' => str_repeat('a', times: 32),
        'payload' => base64_decode('RbBSWVb2yzBKsLShla3fezRzK8jTJUDltteW+rGC4JWyZ/JPYLejoIIITyI=', strict: true),
        'key_version' => 'data-1',
        'format_version' => 1,
    ];

    expect($reader->decrypt($record))->toBe(['city' => 'Tokyo']);
})->group('payload-compatibility');

it('rejects an authenticated header without a payload body', function (): void {
    $cipher = new OpenSslPayloadCipher();
    $key = str_repeat('k', times: 32);
    $header = $cipher->encrypt('', $key, 'record');

    expect(fn() => $cipher->decrypt($header, $key, 'record'))->toThrow(VaultException::class);
});
