<?php

declare(strict_types=1);

namespace App\Core\Cryptography;

use App\Core\VaultException;
use SensitiveParameter;

/** @internal */
final class PayloadCipher
{
    public const int FORMAT_VERSION = 1;
    public const int NONCE_LENGTH = 12;

    private const string ALGORITHM = 'aes-256-gcm';
    private const int TAG_LENGTH = 16;

    public static function associatedData(string $id, string $schema, string $keyVersion): string
    {
        return json_encode(['payload', $id, $schema, self::FORMAT_VERSION, $keyVersion], JSON_THROW_ON_ERROR);
    }

    public static function encrypt(
        #[SensitiveParameter]
        string $plaintext,
        #[SensitiveParameter]
        string $key,
        string $nonce,
        string $aad,
    ): string {
        self::validateKey($key);
        if (strlen($nonce) !== self::NONCE_LENGTH) {
            throw new VaultException();
        }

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

    public static function decrypt(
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
