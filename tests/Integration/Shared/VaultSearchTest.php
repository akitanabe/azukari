<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Cryptography\OpenSslPayloadCipher;
use Azukari\Core\Cryptography\PayloadCipher;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\ProtectedRecord;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;
use Azukari\Example\AddressVault;

beforeEach(function (): void {
    $this->database->migrateIndexes($this->pdo);
    $this->indexed = indexed_vault($this->pdo);
    $this->search = indexed_vault_search($this->pdo);
})->with('databases');

it('matches only the selected field exactly and excludes revoked and erased records', function (): void {
    $a = $this->indexed->issue($this->admin, ['city' => '中央区', 'building' => null]);
    $b = $this->indexed->issue($this->admin, ['city' => '中央区', 'building' => '別館']);
    $this->indexed->issue($this->admin, ['city' => '中央区東', 'building' => '中央区']);
    $reader = indexed_vault_search($this->database->connect());
    expect(iterator_count($reader->searchExact($this->admin, 'city', '中央区')))
        ->toBe(2)
        ->and(iterator_to_array($reader->searchExact($this->admin, 'building', '')))
        ->toBe([]);
    $this->indexed->revoke($this->admin, $a);
    $matches = iterator_to_array($reader->searchExact($this->admin, 'city', '中央区'));
    expect($matches)->toHaveCount(1)->and($matches[0]->read('building')->value)->toBe('別館');
    $this->indexed->erase($this->admin, $b);
    expect(iterator_to_array($reader->searchExact($this->admin, 'city', '中央区')))
        ->toBe([])
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
        ->toBe(3);

    $this->indexed->erase($this->admin, $a);
    $stillVisible = iterator_to_array($reader->searchExact($this->admin, 'building', '中央区'));
    expect(iterator_to_array($reader->searchExact($this->admin, 'city', '中央区')))
        ->toBe([])
        ->and($stillVisible)
        ->toHaveCount(1)
        ->and($stillVisible[0]->read('city')->value)
        ->toBe('中央区東')
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
        ->toBe(2);
})->group('Azukari.Search.SearchExact', 'Azukari.Search.SearchLifecycle', 'Azukari.Search.SearchCompleteness');

it('separates tags by field and omits null values', function (): void {
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => '東京']);
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    $tags = $this->pdo->query('SELECT tag FROM vault_blind_indexes')->fetchAll(PDO::FETCH_COLUMN);
    expect($tags)->toHaveCount(3)->and(array_unique($tags))->toHaveCount(2)->and($tags)->not->toContain('東京');
})->group('Azukari.Search.IndexSelection', 'Azukari.Search.IndexConsistency');

it('preserves valid field names through issuance, resolution and indexed search', function (
    string $_database,
    string $field,
): void {
    $schema = new Schema('address', [$field => false], referenceKey: null, blindIndexes: [SearchIndex::exact($field)]);
    $store = vault_store($this->pdo, $schema);
    $vault = new Vault($store, $schema, address_authorizer(), address_keys());
    $search = new VaultSearch($store, $schema, address_authorizer(), address_keys());
    $token = $vault->issue($this->admin, [$field => '東京']);

    $matches = iterator_to_array($search->searchExact($this->admin, $field, '東京'));
    expect($vault->resolve($this->admin, $token)->read($field)->value)
        ->toBe('東京')
        ->and($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read($field)->value)
        ->toBe('東京');
})->with([
    'empty field name' => '',
    'embedded NUL' => "a\0b",
    'leading zero' => '01',
    'Unicode' => '市区町村',
])->group('Azukari.Record.SchemaValidity');

it('indexes empty strings but skips null and unconfigured fields', function (): void {
    $schema = new Schema(
        'address',
        ['city' => false, 'building' => true],
        referenceKey: null,
        blindIndexes: [SearchIndex::exact('building')],
    );
    $store = vault_store($this->pdo, $schema);
    $vault = new Vault($store, $schema, address_authorizer(), address_keys());
    $search = new VaultSearch($store, $schema, address_authorizer(), address_keys());
    $vault->issue($this->admin, ['city' => 'A', 'building' => '']);
    $vault->issue($this->admin, ['city' => 'B', 'building' => null]);

    $matches = iterator_to_array($search->searchExact($this->admin, 'building', ''));
    expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
        ->toBe(1)
        ->and($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read('city')->value)
        ->toBe('A')
        ->and(iterator_to_array($search->searchExact($this->admin, 'building', 'B')))
        ->toBe([])
        ->and(fn() => $search->searchExact($this->admin, 'city', 'A')->rewind())
        ->toThrow(VaultException::class);
})->group(
    'Azukari.Search.IndexSelection',
    'Azukari.Search.IndexConsistency',
    'Azukari.Search.SearchEligibility',
    'Azukari.Search.SearchExact',
);

it('indexes the normalized fields by name regardless of input order', function (): void {
    $this->indexed->issue($this->admin, ['building' => '01', 'city' => '1']);
    $this->indexed->issue($this->admin, ['city' => '01', 'building' => '1']);

    foreach (['city' => 'building', 'building' => 'city'] as $field => $other) {
        $matches = iterator_to_array($this->search->searchExact($this->admin, $field, '01'));
        expect($matches)
            ->toHaveCount(1)
            ->and($matches[0]->read($field)->value)
            ->toBe('01')
            ->and($matches[0]->read($other)->value)
            ->toBe('1');
    }
})->group('Azukari.Search.IndexConsistency');

it('leaves no searchable entry when normalization fails', function (string $_database, array $input): void {
    expect(fn() => $this->indexed->issue($this->admin, $input))
        ->toThrow(VaultException::class)
        ->and(iterator_to_array($this->search->searchExact($this->admin, 'city', '東京')))
        ->toBe([])
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
        ->toBe(0);
})->with([
    'absent nullable field' => [['city' => '東京']],
    'unknown field' => [['city' => '東京', 'building' => null, 'street' => '駅前']],
    'non-string field' => [['city' => '東京', 'building' => 1]],
])->group('Azukari.Search.IndexConsistency');

it('rejects unauthorized or unconfigured searches even without hits', function (): void {
    $unindexed = AddressVault::schema();
    expect(fn() => $this->search->searchExact(new AccessContext('operator'), 'city', 'x')->rewind())
        ->toThrow(VaultException::class)
        ->and(
            fn() => new VaultSearch(
                vault_store($this->pdo, $unindexed),
                $unindexed,
                address_authorizer(),
                address_keys(),
            ),
        )
        ->toThrow(VaultException::class)
        ->and(fn() => $this->search->searchExact($this->admin, 'unknown', 'x')->rewind())
        ->toThrow(VaultException::class);
})->group('Azukari.Search.SearchEligibility', 'Azukari.Search.SearchFailure');

it('requires explicit full search permission even for a masked field', function (): void {
    $policy = new class implements VaultAuthorizer {
        public function authorize(AccessRequest $request): AccessDecision
        {
            return new AccessDecision(true, ['city' => Disclosure::Masked]);
        }
    };
    $search = indexed_vault_search($this->pdo, $policy);
    expect(fn() => $search->searchExact($this->admin, 'city', '東京')->rewind())->toThrow(VaultException::class);
})->group('Azukari.Authorization.CanSearch', 'Azukari.Search.SearchEligibility');

it('requires full search permission at both schema and row levels', function (
    string $_database,
    bool $allowed,
    ?Disclosure $permission,
    bool $expected,
): void {
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => 'A']);
    $fields = ['building' => Disclosure::Full];
    if ($permission !== null) {
        $fields['city'] = $permission;
    }
    $policy = new class(new AccessDecision($allowed, $fields)) implements VaultAuthorizer {
        public bool $checkRow = true;

        public function __construct(
            private AccessDecision $decision,
        ) {}

        public function authorize(AccessRequest $request): AccessDecision
        {
            if ($request->operation === Operation::Search && ($request->vaultId !== null) === $this->checkRow) {
                return $this->decision;
            }

            return new AccessDecision(true, ['city' => Disclosure::Full]);
        }
    };
    $search = indexed_vault_search($this->pdo, $policy);
    $lookup = fn() => iterator_to_array($search->searchExact($this->admin, 'city', '東京'));

    expect($lookup())->toHaveCount($expected ? 1 : 0);

    $policy->checkRow = false;
    if (!$expected) {
        expect($lookup)->toThrow(VaultException::class);
        return;
    }

    expect($lookup())->toHaveCount(1);
})->with([
    'allowed, full' => [true, Disclosure::Full, true],
    'allowed, masked' => [true, Disclosure::Masked, false],
    'allowed, denied' => [true, Disclosure::Denied, false],
    'allowed, missing' => [true, null, false],
    'refused, full' => [false, Disclosure::Full, false],
    'refused, masked' => [false, Disclosure::Masked, false],
    'refused, denied' => [false, Disclosure::Denied, false],
    'refused, missing' => [false, null, false],
])->group('Azukari.Authorization.CanSearch', 'Azukari.Search.SearchEligibility');

it('checks row search and resolve permissions before decrypting and only discloses allowed fields', function (): void {
    $ids = [];
    $buildings = ['A', 'B', 'C', 'D', 'E', 'F'];
    foreach ($buildings as $building) {
        $this->indexed->issue($this->admin, ['city' => '中央区', 'building' => $building]);
        $current = $this->pdo->query('SELECT id FROM vault_tokens')->fetchAll(PDO::FETCH_COLUMN);
        $ids[] = array_values(array_diff($current, $ids))[0];
    }
    // Both denied candidates must precede the allowed ones, regardless of random ID assignment.
    $buildingById = array_combine($ids, $buildings);
    sort($ids, SORT_STRING);
    $this->pdo
        ->prepare("UPDATE address_vault SET payload = X'00' WHERE vault_id IN (?, ?)")
        ->execute([$ids[0], $ids[1]]);
    $policy = new class($ids) implements VaultAuthorizer {
        public function __construct(
            private array $ids,
        ) {}

        public function authorize(AccessRequest $request): AccessDecision
        {
            return match ($request->operation) {
                Operation::Search => new AccessDecision($request->vaultId !== $this->ids[0], [
                    'city' => Disclosure::Full,
                ]),
                Operation::Resolve => new AccessDecision($request->vaultId !== $this->ids[1], [
                    'building' => Disclosure::Full,
                ]),
                default => new AccessDecision(false),
            };
        }
    };
    $matches = indexed_vault_search($this->pdo, $policy)->searchExact($this->admin, 'city', '中央区');

    $visible = array_map(static fn(string $id): string => $buildingById[$id], array_slice($ids, offset: 2));
    $actual = [];
    foreach ($matches as $match) {
        expect($match->read('city')->disclosure)->toBe(Disclosure::Denied);
        $actual[] = $match->read('building')->value;
    }
    expect($actual)->toBe($visible);
})->group('Azukari.Search.SearchExact', 'Azukari.Search.SearchFailure', 'Azukari.Search.SearchCompleteness');

it('reads a candidate data key only for active rows allowed by both operations', function (
    string $_database,
    bool $revoked,
    bool $rowSearch,
    bool $resolve,
    int $expectedReads,
): void {
    $token = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    if ($revoked) {
        $this->indexed->revoke($this->admin, $token);
    }

    $policy = new class($rowSearch, $resolve) implements VaultAuthorizer {
        public function __construct(
            private bool $rowSearch,
            private bool $resolve,
        ) {}

        public function authorize(AccessRequest $request): AccessDecision
        {
            return match ($request->operation) {
                Operation::Search => new AccessDecision($request->vaultId === null || $this->rowSearch, [
                    'city' => Disclosure::Full,
                ]),
                Operation::Resolve => new AccessDecision($this->resolve),
                default => new AccessDecision(false),
            };
        }
    };
    $reads = 0;
    $keys = address_keys(static function () use (&$reads): void {
        ++$reads;
    });
    $schema = indexed_schema();
    $search = new VaultSearch(vault_store($this->pdo, $schema), $schema, $policy, $keys);
    $matches = iterator_to_array($search->searchExact($this->admin, 'city', '東京'));
    expect($reads)->toBe($expectedReads)->and($matches)->toHaveCount($expectedReads);
})->with([
    'active, both allowed' => [false, true, true, 1],
    'active, search only' => [false, true, false, 0],
    'active, resolve only' => [false, false, true, 0],
    'active, neither' => [false, false, false, 0],
    'revoked, both allowed' => [true, true, true, 0],
    'revoked, search only' => [true, true, false, 0],
    'revoked, resolve only' => [true, false, true, 0],
    'revoked, neither' => [true, false, false, 0],
])->group('Azukari.Search.CandidateEligibility');

it('authorizes the same candidate before decryption and discloses only after a match', function (
    string $_database,
    string $scenario,
    int $steps,
): void {
    $token = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    if ($scenario === 'revoked') {
        $this->indexed->revoke($this->admin, $token);
    }
    if ($scenario === 'mismatch') {
        // Reuse the original tag on a different payload, leaving just one candidate.
        $tag = $this->pdo->query('SELECT tag FROM vault_blind_indexes')->fetchColumn();
        $this->indexed->erase($this->admin, $token);
        $this->indexed->issue($this->admin, ['city' => '大阪', 'building' => null]);
        $this->pdo->prepare('UPDATE vault_blind_indexes SET tag = ?')->execute([$tag]);
    }
    $id = $this->pdo->query('SELECT id FROM vault_tokens')->fetchColumn();
    $trace = new ArrayObject();
    $policy = new class($trace, $scenario) implements VaultAuthorizer {
        public function __construct(
            private ArrayObject $trace,
            private string $scenario,
        ) {}

        public function authorize(AccessRequest $request): AccessDecision
        {
            $stage = match ($request->operation) {
                Operation::Search => $request->vaultId === null ? 'schema' : 'row',
                Operation::Resolve => 'resolve',
                default => throw new LogicException(),
            };
            $this->trace[] = [$stage, $request->vaultId];
            return new AccessDecision($this->scenario !== $stage, [
                'city' => $stage === 'resolve' ? Disclosure::Masked : Disclosure::Full,
            ]);
        }
    };
    $keys = address_keys(static function () use ($trace): void {
        $trace[] = 'key';
    });
    $cipher = new class($trace) implements PayloadCipher {
        public function __construct(
            private ArrayObject $trace,
        ) {}

        public function formatVersion(): int
        {
            return new OpenSslPayloadCipher()->formatVersion();
        }

        public function encrypt(string $plaintext, string $key, string $aad): string
        {
            throw new LogicException();
        }

        public function decrypt(string $payload, string $key, string $aad): string
        {
            $this->trace[] = 'decrypt';
            return new OpenSslPayloadCipher()->decrypt($payload, $key, $aad);
        }
    };
    $mask = static function (string $value) use ($trace): string {
        $trace[] = 'mask';
        return '[' . $value . ']';
    };
    $schema = new Schema(
        'address',
        ['city' => false, 'building' => true],
        referenceKey: null,
        masks: ['city' => $mask],
        blindIndexes: [SearchIndex::exact('city'), SearchIndex::exact('building')],
    );
    $search = new VaultSearch(vault_store($this->pdo, $schema), $schema, $policy, $keys, $cipher);
    $lookup = fn() => iterator_to_array($search->searchExact($this->admin, 'city', '東京'));
    $sequence = [['schema', null], ['row', $id], ['resolve', $id], 'key', 'decrypt', 'mask'];
    $expected = array_slice($sequence, offset: 0, length: $steps);
    if ($scenario === 'schema') {
        expect($lookup)->toThrow(VaultException::class)->and($trace->getArrayCopy())->toBe($expected);
        return;
    }

    $matches = $lookup();
    expect($trace->getArrayCopy())->toBe($expected);
    expect($matches)->toHaveCount($scenario === 'match' ? 1 : 0);
    if ($scenario === 'match') {
        expect($matches[0]->read('city')->value)->toBe('[東京]')->and($trace->getArrayCopy())->toBe($sequence);
    }
})->with([
    'schema denied' => ['schema', 1],
    'revoked' => ['revoked', 1],
    'row search denied' => ['row', 2],
    'resolve denied' => ['resolve', 3],
    'false candidate' => ['mismatch', 5],
    'exact match' => ['match', 6],
])->group('Azukari.Search.DecryptionOrder');

it('compares the decrypted field byte for byte even for identical index tags', function (
    string $_database,
    string $query,
    array $candidate,
): void {
    $schema = new Schema('address', ['building' => true], referenceKey: null, blindIndexes: [
        SearchIndex::exact('building'),
    ]);
    $writer = new Vault(vault_store($this->pdo, $schema), $schema, address_authorizer(), address_keys());
    $writer->issue($this->admin, ['building' => $query]);
    $tag = $this->pdo->query('SELECT tag FROM vault_blind_indexes')->fetchColumn();

    // Give the second record the same tag even if building is absent or null.
    $schema = new Schema(
        'address',
        array_fill_keys(array_keys($candidate), value: true),
        referenceKey: null,
        blindIndexes: [SearchIndex::exact('city')],
    );
    $writer = new Vault(vault_store($this->pdo, $schema), $schema, address_authorizer(), address_keys());
    $writer->issue($this->admin, $candidate);
    $this->pdo->prepare('UPDATE vault_blind_indexes SET tag = ?')->execute([$tag]);

    $matches = iterator_to_array($this->search->searchExact($this->admin, 'building', $query));
    expect($matches)->toHaveCount(1)->and($matches[0]->read('building')->value)->toBe($query);
})->with([
    'different value' => ['東京', ['city' => '東京', 'building' => '大阪']],
    'numeric strings' => ['1', ['city' => '1', 'building' => '01']],
    'case' => ['Tokyo', ['city' => 'Tokyo', 'building' => 'tokyo']],
    'Unicode normalization' => ['é', ['city' => 'é', 'building' => "e\u{0301}"]],
    'missing field' => ['', ['city' => '']],
    'explicit null' => ['', ['city' => '', 'building' => null]],
])->group('Azukari.Search.MatchesExact', 'Azukari.Search.SearchExact');

it('rejects a false candidate after decrypting its actual value', function (): void {
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    [$tag, $id] = $this->pdo->query('SELECT tag, vault_id FROM vault_blind_indexes')->fetch(PDO::FETCH_NUM);
    $this->indexed->issue($this->admin, ['city' => '大阪', 'building' => null]);
    // Supply an extra candidate while keeping both records fully indexed.
    $this->pdo
        ->prepare('INSERT INTO vault_blind_indexes (tag, vault_id) SELECT ?, id FROM vault_tokens WHERE id <> ?')
        ->execute([$tag, $id]);
    $matches = iterator_to_array($this->search->searchExact($this->admin, 'city', '東京'));
    expect($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read('city')->value)
        ->toBe('東京')
        ->and(iterator_count($this->search->searchExact($this->admin, 'city', '大阪')))
        ->toBe(1);
})->group('Azukari.Search.MatchesExact', 'Azukari.Search.SearchExact', 'Azukari.Search.SearchCompleteness');

it('rejects searches inside a caller transaction', function (): void {
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    $this->pdo->beginTransaction();
    try {
        $this->pdo->exec('UPDATE vault_encryption_usage SET attempts = 7');
        expect(fn() => $this->search->searchExact($this->admin, 'city', '東京')->rewind())
            ->toThrow(VaultException::class)
            ->and($this->pdo->inTransaction())
            ->toBeTrue()
            ->and((int) $this->pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
            ->toBe(7);
    } finally {
        if ($this->pdo->inTransaction()) {
            $this->pdo->rollBack();
        }
    }

    expect((int) $this->pdo->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(1)
        ->and(iterator_count($this->search->searchExact($this->admin, 'city', '東京')))
        ->toBe(1);
})->group('Azukari.Search.SearchFailure', 'Azukari.Storage.TransactionBoundary', 'Azukari.Storage.GuardedOperations');

it('rejects invalid UTF-8 queries even with no hits and accepts empty and multibyte queries', function (): void {
    foreach (["\xFF", "\xE3\x81"] as $invalid) {
        $matches = $this->search->searchExact($this->admin, 'city', $invalid);
        expect($matches->rewind(...))->toThrow(VaultException::class);
    }
    foreach (['', '東京'] as $value) {
        $this->indexed->issue($this->admin, ['city' => $value, 'building' => null]);
        $matches = iterator_to_array($this->search->searchExact($this->admin, 'city', $value));
        expect($matches)->toHaveCount(1)->and($matches[0]->read('city')->value)->toBe($value);
    }
})->group('Azukari.Search.SearchFailure');

it('stops iteration but preserves earlier matches when disclosure fails', function (
    string $_database,
    string $failure,
    int $expectedMaskCalls,
): void {
    foreach (['A', 'B'] as $building) {
        $this->indexed->issue($this->admin, ['city' => '東京', 'building' => $building]);
    }
    if ($failure === 'payload') {
        $this->pdo->exec(
            "UPDATE address_vault SET payload = X'00' WHERE vault_id = (SELECT MAX(id) FROM vault_tokens)",
        );
    }

    $calls = 0;
    $mask = static function (string $value) use (&$calls, $failure): string {
        ++$calls;
        if ($failure === 'mask' && $calls === 2) {
            throw new RuntimeException('Mask failed');
        }
        return '***';
    };
    $schema = new Schema(
        'address',
        ['city' => false, 'building' => true],
        referenceKey: null,
        masks: ['building' => $mask],
        blindIndexes: [SearchIndex::exact('city'), SearchIndex::exact('building')],
    );
    $policy = new class implements VaultAuthorizer {
        public function authorize(AccessRequest $request): AccessDecision
        {
            return new AccessDecision(true, ['city' => Disclosure::Full, 'building' => Disclosure::Masked]);
        }
    };
    $search = new VaultSearch(vault_store($this->pdo, $schema), $schema, $policy, address_keys());
    $matches = $search->searchExact($this->admin, 'city', '東京');
    $first = $matches->current();
    expect($calls)
        ->toBe(1)
        ->and($matches->next(...))
        ->toThrow(VaultException::class)
        ->and($matches->valid())
        ->toBeFalse()
        ->and($first->read('building')->value)
        ->toBe('***')
        ->and($calls)
        ->toBe($expectedMaskCalls);
})->with([
    'corrupt payload' => ['payload', 1],
    'throwing mask' => ['mask', 2],
])->group('Azukari.Search.SearchFailure', 'Azukari.Search.StreamingSearch');

it('finds indexed records across connections and removes their tags on erasure', function (): void {
    $token = $this->indexed->issue($this->admin, ['city' => '千代田区', 'building' => '本館']);
    $reader = indexed_vault_search($this->database->connect());

    expect($reader->searchExact($this->admin, 'city', '千代田区')->current()->read('building')->value)->toBe('本館');

    $this->indexed->revoke($this->admin, $token);
    expect(iterator_to_array($reader->searchExact($this->admin, 'city', '千代田区')))->toBe([]);

    $this->indexed->erase($this->admin, $token);
    expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())->toBe(0);
})->group('Azukari.Search.SearchLifecycle', 'Azukari.Storage.ConnectionValidity');

it('distinguishes an empty indexed value from null and zero across connections', function (): void {
    foreach (['empty' => '', 'missing' => null, 'zero' => '0'] as $city => $building) {
        $this->indexed->issue($this->admin, ['city' => $city, 'building' => $building]);
    }
    $reader = indexed_vault_search($this->database->connect());
    $empty = iterator_to_array($reader->searchExact($this->admin, 'building', ''));
    $zero = iterator_to_array($reader->searchExact($this->admin, 'building', '0'));

    expect($empty)
        ->toHaveCount(1)
        ->and($empty[0]->read('city')->value)
        ->toBe('empty')
        ->and($zero)
        ->toHaveCount(1)
        ->and($zero[0]->read('city')->value)
        ->toBe('zero');
})->group('Azukari.Search.IndexConsistency', 'Azukari.Search.MatchesExact');

it('keeps other records searchable when erasing a record with identical tags', function (): void {
    $data = ['city' => '東京', 'building' => '本館'];
    $first = $this->indexed->issue($this->admin, $data);
    $second = $this->indexed->issue($this->admin, $data);
    $other = $this->database->connect();
    $reader = indexed_vault_search($other);

    expect(iterator_count($reader->searchExact($this->admin, 'city', '東京')))->toBe(2);
    $this->indexed->erase($this->admin, $first);

    expect(iterator_count($reader->searchExact($this->admin, 'city', '東京')))
        ->toBe(1)
        ->and(iterator_count($reader->searchExact($this->admin, 'building', '本館')))
        ->toBe(1)
        ->and(fn() => indexed_vault($other)->resolve($this->admin, $first))
        ->toThrow(VaultException::class)
        ->and(indexed_vault($other)->resolve($this->admin, $second)->read('building')->value)
        ->toBe('本館')
        ->and((int) $other->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
        ->toBe(2);
})->group('Azukari.Search.SearchLifecycle');

it('stops iteration when an authorized matching payload cannot be authenticated', function (): void {
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => '本館']);
    $this->pdo->exec("UPDATE address_vault SET payload = X'00'");
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => '別館']);
    $reader = indexed_vault_search($this->database->connect());

    expect(fn() => iterator_to_array($reader->searchExact($this->admin, 'city', '東京')))
        ->toThrow(VaultException::class)
        ->and($reader->searchExact($this->admin, 'building', '別館')->current()->read('city')->value)
        ->toBe('東京');
})->group('Azukari.Search.SearchFailure');

it('returns matches in ascending internal ID order across connections', function (): void {
    $keys = address_keys();
    $key = $keys->tokenKey($keys->activeTokenKeyVersion());
    $buildings = [];
    foreach (['本館', '別館', '新館'] as $building) {
        $token = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => $building]);
        $buildings[$token->lookupHash($key)] = $building;
    }
    $hashes = $this->pdo->query('SELECT token_hash FROM vault_tokens ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
    $expected = array_map(static fn(string $hash): string => $buildings[$hash], $hashes);

    $reader = indexed_vault_search($this->database->connect());
    $matches = iterator_to_array($reader->searchExact($this->admin, 'city', '東京'));
    expect(array_map(static fn(ProtectedRecord $record): string => $record->read('building')->value, $matches))
        ->toBe($expected);
})->group('Azukari.Search.SearchExact', 'Azukari.Search.SearchCompleteness');

it('returns identical matches once per ID across token versions and excludes other schemas', function (): void {
    $data = ['city' => '東京', 'building' => null];
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => '別スキーマ']);
    $this->pdo->exec("UPDATE vault_tokens SET schema_name = 'other'");
    $old = $this->indexed->issue($this->admin, $data);
    $this->pdo->exec("UPDATE vault_tokens SET token_key_version = 'token-2' WHERE schema_name = 'address'");
    $this->indexed->issue($this->admin, $data);

    $matches = iterator_to_array($this->search->searchExact($this->admin, 'city', '東京'));
    expect(fn() => $this->indexed->resolve($this->admin, $old))
        ->toThrow(VaultException::class)
        ->and($matches)
        ->toHaveCount(2);
    foreach ($matches as $match) {
        expect($match->read('city')->value)->toBe('東京')->and($match->read('building')->value)->toBeNull();
    }
})->group('Azukari.Search.SearchCompleteness', 'Azukari.Vault.TokenLookup');

it('cannot discover a matching record whose index entry is missing', function (): void {
    $token = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    $this->pdo->exec('DELETE FROM vault_blind_indexes');

    expect($this->indexed->resolve($this->admin, $token)->read('city')->value)
        ->toBe('東京')
        ->and(iterator_to_array($this->search->searchExact($this->admin, 'city', '東京')))
        ->toBe([]);
})->group('Azukari.Search.SearchCompleteness');

it('searches and discloses records using the payload format configured on the writer', function (): void {
    $schema = indexed_schema();
    $store = vault_store($this->pdo, $schema);
    $cipher = alternate_payload_cipher();
    $writer = new Vault($store, $schema, address_authorizer(), address_keys(), $cipher);
    $writer->issue($this->admin, ['city' => '東京', 'building' => null]);
    $reader = new VaultSearch($store, $schema, address_authorizer(), address_keys(), $cipher);

    expect($reader->searchExact($this->admin, 'city', '東京')->current()->read('city')->value)
        ->toBe('東京')
        ->and(fn() => $this->search->searchExact($this->admin, 'city', '東京')->rewind())
        ->toThrow(VaultException::class);
})->group('Azukari.Search.SearchFailure', 'Azukari.Record.PayloadVersion');

it('applies the same resolve decision to search, single and duplicate batch reads', function (): void {
    $token = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => 'A101']);
    $policy = new class implements VaultAuthorizer {
        public function authorize(AccessRequest $request): AccessDecision
        {
            return match ($request->operation) {
                Operation::Search => new AccessDecision(true, ['city' => Disclosure::Full]),
                Operation::Resolve => new AccessDecision(true, ['building' => Disclosure::Masked]),
                default => new AccessDecision(false),
            };
        }
    };
    $schema = new Schema(
        'address',
        ['city' => false, 'building' => true],
        referenceKey: null,
        masks: [
            'building' => static fn(string $value): string => substr($value, offset: 0, length: 1) . '*',
        ],
        blindIndexes: [SearchIndex::exact('city'), SearchIndex::exact('building')],
    );
    $store = vault_store($this->pdo, $schema);
    $vault = new Vault($store, $schema, $policy, address_keys());
    $search = new VaultSearch($store, $schema, $policy, address_keys());
    $matches = iterator_to_array($search->searchExact($this->admin, 'city', '東京'));
    $single = $vault->resolve($this->admin, $token);
    $batch = $vault->resolveMany($this->admin, [$token, $token]);
    $this->indexed->revoke($this->admin, $token);

    expect($matches)
        ->toHaveCount(1)
        ->and($batch)
        ->toHaveCount(2)
        ->and($matches[0]->read('city')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($matches[0]->read('city')->value)
        ->toBeNull()
        ->and($matches[0]->read('building')->disclosure)
        ->toBe(Disclosure::Masked)
        ->and($matches[0]->read('building')->value)
        ->toBe('A*');
    foreach ([$single, ...$batch] as $record) {
        expect($record->read('city'))
            ->toEqual($matches[0]->read('city'))
            ->and($record->read('building'))
            ->toEqual($matches[0]->read('building'));
    }
})->group('Azukari.Vault.ReadConsistency');

it('checks the format of an authorized false candidate before comparison and retains earlier hits', function (): void {
    $schema = indexed_schema();
    $store = vault_store($this->pdo, $schema);
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    $writer = new Vault($store, $schema, address_authorizer(), address_keys(), alternate_payload_cipher());
    $writer->issue($this->admin, ['city' => '大阪', 'building' => null]);

    // Make the first ID a real hit and the second a false candidate, regardless of random ID order.
    [$first, $second] = $this->pdo
        ->query('SELECT i.vault_id, i.tag, p.format_version FROM vault_blind_indexes i
         JOIN address_vault p ON p.vault_id = i.vault_id ORDER BY i.vault_id')
        ->fetchAll(PDO::FETCH_ASSOC);
    $this->pdo
        ->prepare('INSERT INTO vault_blind_indexes (tag, vault_id) VALUES (?, ?)')
        ->execute([$first['tag'], $second['vault_id']]);
    $city = $first['format_version'] === 1 ? '東京' : '大阪';
    $cipher = $first['format_version'] === 1 ? new OpenSslPayloadCipher() : alternate_payload_cipher();

    $admin = address_authorizer();
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy
        ->method('authorize')
        ->willReturnCallback(static function (AccessRequest $request) use ($second, $admin): AccessDecision {
            if ($request->operation === Operation::Resolve && $request->vaultId === $second['vault_id']) {
                return new AccessDecision(false);
            }
            return $admin->authorize($request);
        });
    $reads = 0;
    $keys = address_keys(static function () use (&$reads): void {
        ++$reads;
    });
    $restricted = new VaultSearch($store, $schema, $policy, $keys, $cipher);
    $unrestricted = new VaultSearch($store, $schema, $admin, $keys, $cipher);
    $matches = iterator_to_array($restricted->searchExact($this->admin, 'city', $city));
    expect($matches)->toHaveCount(1)->and($matches[0]->read('city')->value)->toBe($city)->and($reads)->toBe(1);

    $reads = 0;
    $matches = $unrestricted->searchExact($this->admin, 'city', $city);
    $firstHit = $matches->current();
    expect($matches->next(...))
        ->toThrow(VaultException::class)
        ->and($firstHit->read('city')->value)
        ->toBe($city)
        ->and($reads)
        ->toBe(1);
})->group('Azukari.Vault.StoredSearch', 'Azukari.Search.StreamingSearch');
