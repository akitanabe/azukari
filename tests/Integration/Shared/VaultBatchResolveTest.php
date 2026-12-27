<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\ProtectedRecord;
use Azukari\Core\Token;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

beforeEach()->with('databases');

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
        vault_store($this->pdo, AddressVault::schema()),
        AddressVault::schema(),
        $authorizer,
        address_keys(static function () use (&$dataKeyReads): void {
            ++$dataKeyReads;
        }),
    );

    $records = $vault->resolveMany($this->admin, [$osaka, $tokyo, $osaka]);

    expect($dataKeyReads)
        ->toBe(0)
        ->and(array_map(static fn(ProtectedRecord $record): ?string => $record->read('prefecture')->value, $records))
        ->toBe(['大阪府', null, '大阪府'])
        ->and($vault->resolveMany($this->admin, []))
        ->toBe([])
        ->and(fn() => $vault->resolve(new AccessContext('operator'), $tokyo))
        ->toThrow(VaultException::class)
        ->and(fn() => $vault->resolveMany(new AccessContext('operator'), [$osaka, $tokyo]))
        ->toThrow(VaultException::class);
})->group('Azukari.Vault.ResolveMany', 'Azukari.Vault.BatchEquivalence');

it('rejects a batch when any token is missing, revoked, or unauthorized', function (): void {
    $active = $this->vault->issue($this->admin, sample_address());
    $revoked = $this->vault->issue($this->admin, sample_address());
    $this->vault->revoke($this->admin, $revoked);
    $missing = new Token(bin2hex(random_bytes(32)));

    $cases = [[$this->admin, $missing], [$this->admin, $revoked], [new AccessContext('stranger'), $active]];
    foreach ($cases as [$context, $token]) {
        expect(fn() => $this->vault->resolve($context, $token))
            ->toThrow(VaultException::class)
            ->and(fn() => $this->vault->resolveMany($context, [$active, $token]))
            ->toThrow(VaultException::class);
    }
})->group('Azukari.Vault.ResolveMany', 'Azukari.Vault.BatchEquivalence');

it('resolves records across connections with batch order and field permissions', function (): void {
    $otherConnection = $this->database->connect();
    $otherVault = address_vault($otherConnection);
    $tokyo = $this->vault->issue($this->admin, sample_address());
    $osaka = $this->vault->issue($this->admin, array_replace(sample_address(), ['prefecture' => '大阪府']));

    $records = $otherVault->resolveMany($this->admin, [$osaka, $tokyo, $osaka]);
    $operatorRecord = $otherVault->resolveMany(new AccessContext('operator'), [$tokyo])[0];

    expect($otherVault->resolve($this->admin, $tokyo)->read('prefecture')->value)
        ->toBe('東京都')
        ->and(array_map(static fn(ProtectedRecord $record): ?string => $record->read('prefecture')->value, $records))
        ->toBe(['大阪府', '東京都', '大阪府'])
        ->and($operatorRecord->read('prefecture')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($operatorRecord->read('postal_code')->disclosure)
        ->toBe(Disclosure::Masked);
})->group('Azukari.Vault.ResolveMany', 'Azukari.Vault.BatchEquivalence');

it('defers payload errors to the affected record without blocking other batch reads', function (): void {
    $damaged = $this->vault->issue($this->admin, sample_address());
    $this->pdo->exec("UPDATE address_vault SET payload = X'00'");
    $valid = $this->vault->issue($this->admin, array_replace(sample_address(), ['city' => '大阪市']));
    $reader = address_vault($this->database->connect());

    [$first, $second] = $reader->resolveMany($this->admin, [$damaged, $valid]);

    expect(fn() => $first->read('city'))
        ->toThrow(VaultException::class)
        ->and($second->read('city')->value)
        ->toBe('大阪市');
})->group('Azukari.Record.ReaderLifecycle');

it('rejects the entire batch when a token cannot be joined to its payload in the current scope', function (
    string $_database,
    string $change,
): void {
    $excluded = $this->vault->issue($this->admin, sample_address());
    $this->pdo->exec($change);
    $active = $this->vault->issue($this->admin, sample_address());
    $reader = address_vault($this->database->connect());

    expect(fn() => $reader->resolve($this->admin, $excluded))
        ->toThrow(VaultException::class)
        ->and(fn() => $reader->resolveMany($this->admin, [$active, $excluded]))
        ->toThrow(VaultException::class)
        ->and($reader->resolveMany($this->admin, [$active])[0]->read('city')->value)
        ->toBe('千代田区');
})->with([
    'different hash' => "UPDATE vault_tokens SET token_hash = 'other'",
    'missing payload' => 'DELETE FROM address_vault',
    'different schema' => "UPDATE vault_tokens SET schema_name = 'other'",
    'different token key version' => "UPDATE vault_tokens SET token_key_version = 'token-2'",
])->group('Azukari.Vault.TokenLookup', 'Azukari.Vault.BatchEquivalence');

it('captures a separate authorization decision for each occurrence of the same token', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $policy = new class implements VaultAuthorizer {
        private int $calls = 0;

        public function authorize(AccessRequest $request): AccessDecision
        {
            return match (++$this->calls) {
                1 => new AccessDecision(true, ['city' => Disclosure::Full]),
                2 => new AccessDecision(true),
                default => new AccessDecision(false),
            };
        }
    };
    $schema = AddressVault::schema();
    $store = vault_store($this->pdo, $schema);
    $vault = new Vault($store, $schema, clone $policy, address_keys());
    $singles = new Vault($store, $schema, clone $policy, address_keys());
    $denied = new Vault($store, $schema, clone $policy, address_keys());
    [$first, $second] = $vault->resolveMany($this->admin, [$token, $token]);

    expect($first->read('city')->value)
        ->toBe('千代田区')
        ->and($second->read('city')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($first->read('city'))
        ->toEqual($singles->resolve($this->admin, $token)->read('city'))
        ->and($second->read('city'))
        ->toEqual($singles->resolve($this->admin, $token)->read('city'))
        ->and(fn() => $singles->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $denied->resolveMany($this->admin, [$token, $token, $token]))
        ->toThrow(VaultException::class);
})->group('Azukari.Vault.ResolveMany', 'Azukari.Vault.BatchEquivalence', 'Azukari.Vault.BatchAuthorization');
