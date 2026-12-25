<?php

declare(strict_types=1);

use Azukari\Core\Token;
use Azukari\Core\VaultException;

it('preserves leading zeros while redacting the token in debug output', function (): void {
    $value = str_repeat('0123456789abcdef', times: 4);
    $token = new Token($value);

    expect($token->value)->toBe($value)->and(print_r($token, return: true))->not->toContain($value);
})->group('Azukari.Token.TokenValidity');

it('accepts only 64 lowercase hexadecimal characters', function (string $value): void {
    expect(fn() => new Token($value))->toThrow(VaultException::class);
})->with([
    'empty' => '',
    'separator' => str_repeat('f', times: 63) . '-',
    'embedded null' => str_repeat('0', times: 32) . "\0" . str_repeat('0', times: 31),
    'mixed case' => 'A' . str_repeat('a', times: 63),
    'too short' => str_repeat('a', times: 63),
    'too long' => str_repeat('a', times: 65),
    'uppercase' => str_repeat('A', times: 64),
    'non-hexadecimal' => str_repeat('0', times: 63) . 'g',
    'trailing newline' => str_repeat('a', times: 64) . "\n",
])->group('Azukari.Token.TokenValidity');

it('uses the decoded token bytes for persistent lookups', function (): void {
    $bytes = str_repeat("\x00\xff", times: 16);
    $key = str_repeat('k', times: 32);
    $token = new Token(bin2hex($bytes));

    expect($token->lookupHash($key))->toBe(hash_hmac('sha256', $bytes, $key));
});

it('rejects lookup keys of the wrong byte length', function (int $length): void {
    $token = new Token(str_repeat('0', times: 64));
    expect(fn() => $token->lookupHash(str_repeat('k', $length)))->toThrow(VaultException::class);
})->with([31, 33]);
