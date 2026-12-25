<?php

declare(strict_types=1);

namespace Tests\Support;

use Azukari\Core\VaultException;
use Pest\Mutate\Event\Events\TestSuite\FinishMutationSuite;
use Pest\Mutate\Event\Events\TestSuite\FinishMutationSuiteSubscriber;
use Pest\Mutate\Event\Facade;
use Pest\Mutate\Mutation;
use Pest\Mutate\Plugins\Mutate;
use Pest\Mutate\Support\MutationTestResult;
use Pest\Mutate\Support\StreamWrapper;
use PHPUnit\Framework\ExpectationFailedException;
use RuntimeException;
use Symfony\Component\Process\Process;

require_once dirname(__DIR__, levels: 2) . '/vendor/autoload.php';

$file = getenv(Mutate::ENV_MUTATION_TESTING);
if ($file !== false) {
    // PHPUnit's isolated processes load the bootstrap without booting Pest's plugins.
    if (!class_exists(StreamWrapper::class, autoload: false)) {
        StreamWrapper::start($file, getenv(Mutate::ENV_MUTATION_FILE));
    }
    return;
}

Facade::instance()->registerSubscriber(new class implements FinishMutationSuiteSubscriber {
    // Pest IDs include the checkout path. Pin the relative path, operator and actual diff instead.
    // Each entry requires a rationale in docs/testing.md.
    private const array MAY_SKIP = [
        'Storage/MysqlVaultStore.php:RemoveBooleanCast:a8dcf1c6d6c61c6a',
        'Storage/PdoRecordLookup.php:DecrementInteger:e5f973b7799692c6',
        'Storage/PdoRecordLookup.php:IncrementInteger:b1ee9bef5e789380',
        'Storage/PdoRecordLookup.php:DecrementInteger:ea07bfd103f03b81',
        'Storage/PdoRecordLookup.php:IncrementInteger:b36223265f6fa32c',
        'Token.php:RemoveArrayItem:1e0af24ddedea881',
        'Token.php:AlwaysReturnEmptyArray:1e0af24ddedea881',
        'Vault.php:InstanceOfToTrue:fec82f39128f456d',
    ];

    private const array SHOULD = [
        'Vault.php:InstanceOfToFalse:b9f7cdb097e11066',
        'Vault.php:UnwrapArrayUnique:50d9c79fe38e11fb',
        'VaultException.php:RemoveMethodCall:953f9d6341f56de9',
    ];

    public function notify(FinishMutationSuite $event): void
    {
        $results = $event->mutationSuite->repository;
        if (($results->timedOut() + $results->notRun()) > 0) {
            throw new RuntimeException('Invalid mutation run. Check for timeouts or pending tests.');
        }

        $remaining = array_fill_keys(self::MAY_SKIP, value: true);
        $additional = 0;
        $missed = 0;
        $root = strtr(dirname(__DIR__, levels: 2), ['\\' => '/']) . '/src/Core/';
        foreach ($results->all() as $path => $collection) {
            $file = str_replace($root, replace: '', subject: strtr($path, ['\\' => '/']));
            foreach ($collection->tests() as $test) {
                if ($test->result() === MutationTestResult::Tested) {
                    continue;
                }
                $mutation = $test->mutation;
                $key = $file . ':' . $mutation->mutator::name() . ':' . hash('xxh3', $mutation->diff);
                if ($test->result() === MutationTestResult::Uncovered) {
                    if (!detect_constant_mutation($file, $mutation)) {
                        throw new RuntimeException("Undetected mutation at {$key} (line {$mutation->startLine})");
                    }
                    fprintf(STDOUT, "Detected %s (line %d) in supplemental run.\n", $key, $mutation->startLine);
                    ++$additional;
                    continue;
                }
                if ($remaining[$key] ?? false) {
                    unset($remaining[$key]);
                    continue;
                }
                $should = in_array($key, self::SHOULD, strict: true);
                if (!$should) {
                    ++$missed;
                }
                fprintf(
                    STDERR,
                    "%s survivor at %s (line %d)\n",
                    $should ? 'Should' : 'Must',
                    $key,
                    $mutation->startLine,
                );
            }
        }

        if ($remaining !== []) {
            throw new RuntimeException('Review stale May Skip entries ' . implode(', ', array_keys($remaining)));
        }
        $total = $results->total();
        $detected = $results->tested() + $additional;
        $eligible = $total - count(self::MAY_SKIP);
        if ($eligible <= 0) {
            throw new RuntimeException('No eligible mutations.');
        }
        fprintf(
            STDOUT,
            "Supplemental detections %d. Before exclusions %d/%d (%.2f%%).\n",
            $additional,
            $detected,
            $total,
            (100 * $detected) / $total,
        );
        fprintf(
            STDOUT,
            "May Skip %d. Adjusted score %d/%d (%.2f%%). Missed Must %d.\n",
            count(self::MAY_SKIP),
            $detected,
            $eligible,
            (100 * $detected) / $eligible,
            $missed,
        );
        if ($missed > 0 || (100 * $detected) < (90 * $eligible)) {
            throw new RuntimeException('Detect every Must mutation and reach at least 90% after exclusions.');
        }
    }
});

// Xdebug does not map constant declarations to tests. Run Pest's own generated mutant.
function detect_constant_mutation(string $file, Mutation $mutation): bool
{
    $line = trim(file($mutation->file->getRealPath())[$mutation->startLine - 1]);
    [$group, $cases] = match ([$file, $line]) {
        ['Cryptography/OpenSslPayloadCipher.php', 'private const int NONCE_LENGTH = 12;'],
        ['Cryptography/OpenSslPayloadCipher.php', 'private const int TAG_LENGTH = 16;'],
            => ['payload-compatibility', 1],
        ['Storage/PdoVaultStore.php', 'protected const int MAX_ENCRYPTION_ATTEMPTS = 16_777_216;'] => [
            'encryption-limit',
            2,
        ],
        default => [null, 0],
    };
    if ($group === null) {
        return false;
    }

    $report = tempnam(sys_get_temp_dir(), prefix: 'azukari-');
    try {
        $process = new Process([
            PHP_BINARY,
            'vendor/bin/pest',
            "--group={$group}",
            "--log-junit={$report}",
            '--fail-on-skipped',
            '--fail-on-empty-test-suite',
        ], env: [
            Mutate::ENV_MUTATION_TESTING => $mutation->file->getRealPath(),
            Mutate::ENV_MUTATION_FILE => $mutation->modifiedSourcePath,
            'XDEBUG_MODE' => 'off',
        ]);
        $exit = $process->run();
        if ($exit === 0) {
            return false;
        }

        // Only a contract failure in every expected case counts. A broken runner must fail the check.
        $xml = simplexml_load_file($report);
        if ($xml === false) {
            throw new RuntimeException('No valid JUnit report for ' . $group);
        }
        $failures = $xml->xpath('//testcase/failure | //testcase/error');
        if (
            !in_array($exit, [1, 2], strict: true)
            || count($xml->xpath('//testcase')) !== $cases
            || count($failures) !== $cases
        ) {
            throw new RuntimeException($process->getOutput() . $process->getErrorOutput());
        }
        $expected =
            $group === 'encryption-limit' && $mutation->mutator::name() === 'IncrementInteger'
                ? ExpectationFailedException::class
                : VaultException::class;
        foreach ($failures as $failure) {
            if ((string) $failure['type'] !== $expected) {
                throw new RuntimeException((string) $failure);
            }
        }
        return true;
    } finally {
        unlink($report);
    }
}
