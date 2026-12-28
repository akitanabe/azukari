<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Record\Schema;
use Azukari\Core\Storage\VaultStore;
use Azukari\Core\Token;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;

beforeEach(function (): void {
    $store = $this->createStub(VaultStore::class);
    $store->method('schemaName')->willReturn('address');
    $store
        ->method('findRecord')
        ->willReturn([
            'id' => 'old-record',
            'revoked_at' => null,
            'payload' => 'opaque',
            'key_version' => 'old',
            'format_version' => 1,
        ]);
    $this->keys = $this->createMock(VaultKeyProvider::class);
    $this->keys->method('activeTokenKeyVersion')->willReturn('token-1');
    $this->keys->method('tokenKey')->willReturn(str_repeat('t', times: 32));
    $this->keys->expects($this->never())->method('activeDataKeyVersion');
    $this->cipher = $this->createMock(PayloadCipher::class);
    $schema = new Schema('address', ['city' => false], referenceKey: null);
    $this->vault = new Vault($store, $schema, address_authorizer(), $this->keys, $this->cipher);
    $this->token = new Token(str_repeat('a', times: 64));
});

it('rejects an incompatible format at the first read before requesting any data key', function (): void {
    $this->cipher->expects($this->once())->method('formatVersion')->willReturn(2);
    $this->keys->expects($this->never())->method('dataKey');
    $this->cipher->expects($this->never())->method('decrypt');

    $record = $this->vault->resolve(new AccessContext('admin'), $this->token);
    expect(fn() => $record->read('city'))->toThrow(VaultException::class);
})->group('Azukari.Record.PayloadVersion');

it('checks the format and requests only the stored key version on the first field read', function (): void {
    $events = [];
    $this->cipher
        ->method('formatVersion')
        ->willReturnCallback(static function () use (&$events): int {
            $events[] = 'format';
            return 1;
        });
    $this->keys
        ->method('dataKey')
        ->willReturnCallback(static function (string $version) use (&$events): string {
            $events[] = $version;
            return str_repeat('d', times: 32);
        });
    $this->cipher
        ->expects($this->once())
        ->method('decrypt')
        ->willReturnCallback(static function () use (&$events): string {
            $events[] = 'decrypt';
            return '{"city":"Tokyo"}';
        });

    $record = $this->vault->resolve(new AccessContext('admin'), $this->token);
    expect($events)->toBe([]);
    expect($record->read('city')->value)->toBe('Tokyo')->and($record->read('city')->value)->toBe('Tokyo');
    expect($events)->toBe(['format', 'old', 'decrypt']);
})->group('Azukari.Record.PayloadVersion', 'Azukari.Record.ReaderLifecycle');
