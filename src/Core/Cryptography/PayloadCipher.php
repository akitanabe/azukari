<?php

declare(strict_types=1);

namespace Azukari\Core\Cryptography;

use Azukari\Core\VaultException;
use SensitiveParameter;

/** Authenticated encryption of Vault payloads using a 32-byte data key and Vault-supplied associated data. */
interface PayloadCipher
{
    /** Identifies the persisted ciphertext format. Assign distinct versions to incompatible formats. */
    public function formatVersion(): int;

    /** Returns the complete stored payload, including any metadata required for decryption. */
    public function encrypt(
        #[SensitiveParameter]
        string $plaintext,
        #[SensitiveParameter]
        string $key,
        string $aad,
    ): string;

    /** @throws VaultException If the payload cannot be authenticated with the supplied key and associated data. */
    public function decrypt(
        #[SensitiveParameter]
        string $payload,
        #[SensitiveParameter]
        string $key,
        string $aad,
    ): string;
}
