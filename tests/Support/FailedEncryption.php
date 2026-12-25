<?php

declare(strict_types=1);

namespace Azukari\Core\Cryptography;

// @mago-expect lint:excessive-parameter-list -- Match the extension signature including its output parameter.
function openssl_encrypt(
    string $data,
    string $cipher,
    string $key,
    int $options,
    string $nonce,
    ?string &$tag,
    string $aad,
    int $tagLength,
): false {
    $tag = str_repeat('x', $tagLength);

    return false;
}
