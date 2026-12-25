<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Record;
use Azukari\Core\Storage\SqliteVaultStore;
use Azukari\Core\Token;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

it('resolves tokens in input order with duplicates and per-record disclosures', function (): void {
    $tokyo = $this->vault->issue($this->admin, sample_address());
    $tokyoId = $this->pdo->query('SELECT vault_id FROM address_vault LIMIT 1')->fetchColumn();
    $osaka = $this->vault->issue($this->admin, array_replace(sample_address(), ['prefecture' => '大阪府']));
    $authorizer = new class($tokyoId) implements VaultAuthorizer {
        public function __construct(
            private readonly string $tokyoId,
        ) {}

        public function authorize(AccessRequest $request): AccessDecision
        {
            if ($request->context->subjectId === 'operator' && $request->vaultId === $this->tokyoId) {
                return new AccessDecision(false);
            }

            return new AccessDecision(true, [
                'prefecture' => $request->vaultId === $this->tokyoId ? Disclosure::Denied : Disclosure::Full,
            ]);
        }
    };
    $dataKeyReads = 0;
    $vault = new Vault(
        new SqliteVaultStore($this->pdo, AddressVault::schema()),
        AddressVault::schema(),
        $authorizer,
        address_keys(static function () use (&$dataKeyReads): void {
            ++$dataKeyReads;
        }),
    );

    $records = $vault->resolveMany($this->admin, [$osaka, $tokyo, $osaka]);

    expect($dataKeyReads)
        ->toBe(0)
        ->and(array_map(static fn(Record $record): ?string => $record->read('prefecture')->value, $records))
        ->toBe(['大阪府', null, '大阪府'])
        ->and($vault->resolveMany($this->admin, []))
        ->toBe([])
        ->and(fn() => $vault->resolveMany(new AccessContext('operator'), [$osaka, $tokyo]))
        ->toThrow(VaultException::class);
});

it('rejects a batch when any token is missing, revoked, or unauthorized', function (): void {
    $active = $this->vault->issue($this->admin, sample_address());
    $revoked = $this->vault->issue($this->admin, sample_address());
    $this->vault->revoke($this->admin, $revoked);
    $missing = new Token(bin2hex(random_bytes(32)));

    expect(fn() => $this->vault->resolveMany($this->admin, [$active, $missing]))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->resolveMany($this->admin, [$active, $revoked]))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->resolveMany(new AccessContext('stranger'), [$active]))
        ->toThrow(VaultException::class);
});

it('resolves a SQLite batch across multiple lookups', function (): void {
    $pdo = open_vault_database(':memory:');
    $pdo->exec(file_get_contents(__DIR__ . '/../../../example/migrations/001_address.sql'));
    $vault = address_vault($pdo);
    $tokens = [];
    for ($position = 0; $position < 501; ++$position) {
        $tokens[] = $vault->issue($this->admin, array_replace(sample_address(), ['street' => "street {$position}"]));
    }

    $records = $vault->resolveMany($this->admin, $tokens);

    expect($records)
        ->toHaveCount(501)
        ->and($records[499]->read('street')->value)
        ->toBe('street 499')
        ->and($records[500]->read('street')->value)
        ->toBe('street 500');
});
