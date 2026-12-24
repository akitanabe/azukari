<?php

declare(strict_types=1);

namespace Azukari\Core\Cryptography;

use Azukari\Core\VaultException;
use SensitiveParameter;

final class OpenSslPayloadCipher implements PayloadCipher
{
    private const string ALGORITHM = 'aes-256-gcm';
    private const int NONCE_LENGTH = 12;
    private const int TAG_LENGTH = 16;

    public function formatVersion(): int
    {
        return 1;
    }

    public function encrypt(
        #[SensitiveParameter]
        string $plaintext,
        #[SensitiveParameter]
        string $key,
        string $aad,
    ): string {
        self::validateKey($key);
        $nonce = random_bytes(self::NONCE_LENGTH);
        $ciphertext = openssl_encrypt(
            $plaintext,
            self::ALGORITHM,
            $key,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            $aad,
            self::TAG_LENGTH,
        );

        if ($ciphertext === false || strlen($tag) !== self::TAG_LENGTH) {
            throw new VaultException();
        }

        return $nonce . $tag . $ciphertext;
    }

    public function decrypt(
        #[SensitiveParameter]
        string $payload,
        #[SensitiveParameter]
        string $key,
        string $aad,
    ): string {
        self::validateKey($key);
        $headerLength = self::NONCE_LENGTH + self::TAG_LENGTH;
        if (strlen($payload) <= $headerLength) {
            throw new VaultException();
        }

        $plaintext = openssl_decrypt(
            substr($payload, $headerLength),
            self::ALGORITHM,
            $key,
            OPENSSL_RAW_DATA,
            substr($payload, offset: 0, length: self::NONCE_LENGTH),
            substr($payload, self::NONCE_LENGTH, self::TAG_LENGTH),
            $aad,
        );
        if ($plaintext === false) {
            throw new VaultException();
        }

        return $plaintext;
    }

    private static function validateKey(#[SensitiveParameter] string $key): void
    {
        if (strlen($key) !== 32) {
            throw new VaultException();
        }
    }
}
