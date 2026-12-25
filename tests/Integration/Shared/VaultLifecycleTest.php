<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

beforeEach()->with('databases');

it('authorizes revocation and erasure independently of reads', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $operator = new AccessContext('operator');

    expect(fn() => $this->vault->revoke($operator, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->erase($operator, $token))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($operator, $token)->read('city')->value)
        ->toBe('千代田区');
})->group('Azukari.Authorization.OperationAuthorization', 'Azukari.Vault.Revoke', 'Azukari.Vault.Erase');

it('makes revocation visible to the next resolution and allows erasing a revoked token', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $otherVault = address_vault($this->database->connect());
    $otherVault->resolve($this->admin, $token);
    $earlier = $otherVault->resolve(new AccessContext('operator'), $token);

    $this->vault->revoke($this->admin, $token);
    $operator = new AccessContext('operator');
    expect(fn() => $this->vault->revoke($operator, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->erase($operator, $token))
        ->toThrow(VaultException::class);
    $this->vault->revoke($this->admin, $token);

    expect(fn() => $otherVault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(1);

    $this->vault->erase($this->admin, $token);

    expect(fn() => $otherVault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(0)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0);

    // A reader already issued within this request retains its payload and grants.
    expect($earlier->read('postal_code')->value)
        ->toBe('100-****')
        ->and($earlier->read('building')->disclosure)
        ->toBe(Disclosure::Denied);
})->group('Azukari.Vault.Lifecycle', 'Azukari.Vault.Resolve', 'Azukari.Vault.Revoke', 'Azukari.Vault.Erase');

it('targets the schema for issuance and the same record ID for each subsequent operation', function (): void {
    $policy = new class implements VaultAuthorizer {
        public array $requests = [];

        public function authorize(AccessRequest $request): AccessDecision
        {
            $this->requests[] = [$request->operation, $request->vaultId];
            return new AccessDecision(true);
        }
    };
    $schema = AddressVault::schema();
    $vault = new Vault(vault_store($this->pdo, $schema), $schema, $policy, address_keys());
    $token = $vault->issue($this->admin, sample_address());
    $id = $this->pdo->query('SELECT vault_id FROM address_vault')->fetchColumn();
    $reader = $vault->resolve($this->admin, $token);

    // An allowed operation can return a reader with no field grants.
    expect($reader->read('city')->disclosure)->toBe(Disclosure::Denied);
    $vault->revoke($this->admin, $token);
    expect(fn() => $vault->resolve($this->admin, $token))->toThrow(VaultException::class);
    $vault->revoke($this->admin, $token);
    $vault->erase($this->admin, $token);
    expect(fn() => $vault->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $vault->revoke($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $vault->erase($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($policy->requests)
        ->toBe([
            [Operation::Issue,   null],
            [Operation::Resolve, $id],
            [Operation::Revoke,  $id],
            [Operation::Revoke,  $id],
            [Operation::Erase,   $id],
        ]);
})->group(
    'Azukari.Authorization.OperationAuthorization',
    'Azukari.Authorization.CanResolve',
    'Azukari.Vault.Issue',
    'Azukari.Vault.Resolve',
    'Azukari.Vault.Revoke',
    'Azukari.Vault.Erase',
    'Azukari.Vault.Lifecycle',
);

it('keeps revoked and erased tokens unusable after issuing the same contents again', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $denied = new AccessContext('stranger');
    expect(fn() => $this->vault->resolve($denied, $token))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区');

    $revoked = $this->vault->issue($this->admin, sample_address());
    $this->vault->revoke($this->admin, $revoked);
    $this->vault->erase($this->admin, $token);
    $new = $this->vault->issue($this->admin, sample_address());
    expect($this->vault->resolve($this->admin, $new)->read('city')->value)->toBe('千代田区');
    foreach ([$token, $revoked] as $inactive) {
        expect(fn() => $this->vault->resolveMany($this->admin, [$new, $inactive, $new]))
            ->toThrow(VaultException::class);
        foreach ([$this->admin, $denied] as $subject) {
            expect(fn() => $this->vault->resolve($subject, $inactive))->toThrow(VaultException::class);
        }
    }
})->group(
    'Azukari.Authorization.CanResolve',
    'Azukari.Vault.Resolve',
    'Azukari.Vault.Erase',
    'Azukari.Vault.Lifecycle',
    'Azukari.Vault.ContinuedDenial',
);

it('preserves the first revocation time and erases only the revoked record', function (): void {
    $otherConnection = $this->database->connect();
    $otherVault = address_vault($otherConnection);
    $tokyo = $this->vault->issue($this->admin, sample_address());
    $osaka = $this->vault->issue($this->admin, array_replace(sample_address(), ['prefecture' => '大阪府']));

    $this->vault->revoke($this->admin, $tokyo);
    // Make an accidental overwrite visible even when both calls run in the same second.
    $revokedAt = '2000-01-01T00:00:00Z';
    $update = $this->pdo->prepare('UPDATE vault_tokens SET revoked_at = ? WHERE revoked_at IS NOT NULL');
    $update->execute([$revokedAt]);
    expect($update->rowCount())->toBe(1);
    $this->vault->revoke($this->admin, $tokyo);

    expect($otherConnection->query('SELECT revoked_at FROM vault_tokens WHERE revoked_at IS NOT NULL')->fetchColumn())
        ->toBe($revokedAt)
        ->and(fn() => $otherVault->resolveMany($this->admin, [$osaka, $tokyo]))
        ->toThrow(VaultException::class);

    $this->vault->erase($this->admin, $tokyo);

    expect(fn() => $otherVault->resolve($this->admin, $tokyo))
        ->toThrow(VaultException::class)
        ->and($otherVault->resolve($this->admin, $osaka)->read('prefecture')->value)
        ->toBe('大阪府')
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(1)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(1);
})->group('Azukari.Vault.MutationConsistency', 'Azukari.Vault.ContinuedDenial');

it('requires authorization again for a revoked token and releases the transaction after denial', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $this->vault->revoke($this->admin, $token);
    $operator = new AccessContext('operator');
    $other = $this->database->connect();

    expect(fn() => $this->vault->revoke($operator, $token))
        ->toThrow(VaultException::class)
        ->and($this->pdo->inTransaction())
        ->toBeFalse()
        ->and(fn() => $this->vault->erase($operator, $token))
        ->toThrow(VaultException::class)
        ->and($this->pdo->inTransaction())
        ->toBeFalse()
        ->and((int) $other->query('SELECT COUNT(*) FROM vault_tokens WHERE revoked_at IS NOT NULL')->fetchColumn())
        ->toBe(1)
        ->and((int) $other->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(1);

    $this->vault->erase($this->admin, $token);
    expect((int) $other->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())->toBe(0);
})->group('Azukari.Vault.Revoke', 'Azukari.Vault.Erase');

it('keeps stored rows intact when revoke and erase cannot identify a token in scope', function (
    string $_database,
    string $change,
): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $this->pdo->exec($change);
    $other = $this->database->connect();
    $rows = fn(): array => [
        $other->query('SELECT * FROM vault_tokens')->fetchAll(PDO::FETCH_ASSOC),
        $other->query('SELECT * FROM address_vault')->fetchAll(PDO::FETCH_ASSOC),
    ];
    $before = $rows();

    expect(fn() => $this->vault->revoke($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($rows())
        ->toBe($before)
        ->and(fn() => $this->vault->erase($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($rows())
        ->toBe($before)
        ->and($this->pdo->inTransaction())
        ->toBeFalse();
})->with([
    'different schema' => "UPDATE vault_tokens SET schema_name = 'other'",
    'different token key version' => "UPDATE vault_tokens SET token_key_version = 'token-2'",
    'missing payload' => 'DELETE FROM address_vault',
])->group('Azukari.Storage.GuardedOperations', 'Azukari.Vault.TokenLookup');
