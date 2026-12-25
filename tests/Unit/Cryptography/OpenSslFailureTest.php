<?php

declare(strict_types=1);

namespace Tests\Unit\Cryptography;

use Azukari\Core\Cryptography\OpenSslPayloadCipher;
use Azukari\Core\VaultException;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

// PHPUnit needs the autoloader path to run isolated test cases under Pest.
if (!defined('PHPUNIT_COMPOSER_INSTALL')) {
    define('PHPUNIT_COMPOSER_INSTALL', dirname(__DIR__, levels: 3) . '/vendor/autoload.php');
}

final class OpenSslFailureTest extends TestCase
{
    // Keep the namespaced function double out of every test using the real extension.
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testRejectsFailedEncryptionEvenWhenATagWasWritten(): void
    {
        require __DIR__ . '/../../Support/FailedEncryption.php';

        $this->expectException(VaultException::class);
        new OpenSslPayloadCipher()->encrypt('data', str_repeat('k', times: 32), 'record');
    }
}
