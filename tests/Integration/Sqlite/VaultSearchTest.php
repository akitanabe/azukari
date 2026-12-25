<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;
use Azukari\Example\AddressVault;

beforeEach(function (): void {
    $this->pdo->exec(file_get_contents(__DIR__ . '/../../../example/migrations/002_blind_indexes.sql'));
    $this->indexed = indexed_vault($this->pdo);
    $this->search = indexed_vault_search($this->pdo);
});

it('matches only the selected field exactly and excludes revoked and erased records', function (): void {
    $a = $this->indexed->issue($this->admin, ['city' => '中央区', 'building' => null]);
    $b = $this->indexed->issue($this->admin, ['city' => '中央区', 'building' => '別館']);
    $this->indexed->issue($this->admin, ['city' => '中央区東', 'building' => '中央区']);
    $reader = indexed_vault_search(open_vault_database($this->path));
    expect($reader->searchExact($this->admin, 'city', '中央区'))
        ->toHaveCount(2)
        ->and($reader->searchExact($this->admin, 'building', ''))
        ->toBe([]);
    $this->indexed->revoke($this->admin, $a);
    $matches = $reader->searchExact($this->admin, 'city', '中央区');
    expect($matches)->toHaveCount(1)->and($matches[0]->read('building')->value)->toBe('別館');
    $this->indexed->erase($this->admin, $b);
    expect($reader->searchExact($this->admin, 'city', '中央区'))
        ->toBe([])
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
        ->toBe(3);
});

it('removes tags even when erasing through an unindexed SQLite connection', function (): void {
    $token = $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    $connection = new PDO('sqlite:' . $this->path);
    $connection->exec('PRAGMA foreign_keys = OFF');
    address_vault($connection)->erase($this->admin, $token);
    expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())->toBe(0);
});

it('separates tags by field and omits null values', function (): void {
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => '東京']);
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    $tags = $this->pdo->query('SELECT tag FROM vault_blind_indexes')->fetchAll(PDO::FETCH_COLUMN);
    expect($tags)->toHaveCount(3)->and(array_unique($tags))->toHaveCount(2)->and($tags)->not->toContain('東京');
});

it('rejects unauthorized or unconfigured searches even without hits', function (): void {
    $unindexed = AddressVault::schema();
    expect(fn() => $this->search->searchExact(new AccessContext('operator'), 'city', 'x'))
        ->toThrow(VaultException::class)
        ->and(
            fn() => new VaultSearch(
                indexed_store($this->pdo, $unindexed),
                $unindexed,
                address_authorizer(),
                address_keys(),
            ),
        )
        ->toThrow(VaultException::class)
        ->and(fn() => $this->search->searchExact($this->admin, 'unknown', 'x'))
        ->toThrow(VaultException::class);
});

it('requires explicit full search permission even for a masked field', function (): void {
    $policy = new class implements VaultAuthorizer {
        public function authorize(AccessRequest $request): AccessDecision
        {
            return new AccessDecision(true, ['city' => Disclosure::Masked]);
        }
    };
    $search = indexed_vault_search($this->pdo, $policy);
    expect(fn() => $search->searchExact($this->admin, 'city', '東京'))->toThrow(VaultException::class);
});

it('checks row search and resolve permissions before decrypting and only discloses allowed fields', function (): void {
    $ids = [];
    foreach (['A', 'B', 'C'] as $building) {
        $this->indexed->issue($this->admin, ['city' => '中央区', 'building' => $building]);
        $ids[] = $this->pdo->query('SELECT id FROM vault_tokens ORDER BY rowid DESC LIMIT 1')->fetchColumn();
    }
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
    expect($matches)
        ->toHaveCount(1)
        ->and($matches[0]->read('city')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($matches[0]->read('building')->value)
        ->toBe('C');
});

it('rejects a false candidate after decrypting its actual value', function (): void {
    $this->indexed->issue($this->admin, ['city' => '東京', 'building' => null]);
    $tag = $this->pdo->query('SELECT tag FROM vault_blind_indexes')->fetchColumn();
    $this->indexed->issue($this->admin, ['city' => '大阪', 'building' => null]);
    $this->pdo->prepare('UPDATE vault_blind_indexes SET tag = ?')->execute([$tag]);
    $matches = $this->search->searchExact($this->admin, 'city', '東京');
    expect($matches)->toHaveCount(1)->and($matches[0]->read('city')->value)->toBe('東京');
});

it('rolls back the entire issue if index insertion fails', function (): void {
    $this->pdo->exec(
        "CREATE TRIGGER reject_tag BEFORE INSERT ON vault_blind_indexes BEGIN SELECT RAISE(ABORT, 'test'); END",
    );
    expect(fn() => $this->indexed->issue($this->admin, [
        'city' => '東京',
        'building' => null,
    ]))->toThrow(VaultException::class);
    foreach (['vault_tokens', 'address_vault', 'vault_blind_indexes'] as $table) {
        expect((int) $this->pdo->query("SELECT COUNT(*) FROM {$table}")->fetchColumn())->toBe(0);
    }
});

it('rejects searches inside a caller transaction', function (): void {
    $this->pdo->beginTransaction();
    try {
        expect(fn() => $this->search->searchExact($this->admin, 'city', '東京'))->toThrow(VaultException::class);
    } finally {
        $this->pdo->rollBack();
    }
});
