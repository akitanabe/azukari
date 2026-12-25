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

beforeEach()->with('databases');

it('authorizes each operation with the caller, record and ordered fields it addresses', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $policy = new class implements VaultAuthorizer {
        public array $requests = [];
        public ?string $deniedId = null;

        public function authorize(AccessRequest $request): AccessDecision
        {
            $this->requests[] = [
                $request->context,
                $request->operation,
                $request->schema,
                $request->vaultId,
                $request->fields,
            ];
            $allowed = $request->vaultId === null || $request->vaultId !== $this->deniedId;
            return new AccessDecision($allowed, array_fill_keys($request->fields, Disclosure::Full));
        }
    };
    $schema = indexed_schema();
    $vault = new Vault(vault_store($this->pdo, $schema), $schema, $policy, address_keys());
    $search = indexed_vault_search($this->pdo, $policy);
    $reader = new AccessContext('reader');
    $a = $vault->issue($this->admin, ['building' => 'A', 'city' => '東京']);
    $idA = $this->pdo->query('SELECT id FROM vault_tokens')->fetchColumn();
    $b = $vault->issue($this->admin, ['building' => 'B', 'city' => '大阪']);
    $ids = $this->pdo->query('SELECT id FROM vault_tokens')->fetchAll(PDO::FETCH_COLUMN);
    $idB = array_values(array_diff($ids, [$idA]))[0];

    $vault->resolve($reader, $a);
    $vault->resolveMany($reader, [$b, $a, $b]);
    expect($search->searchExact($reader, 'building', 'B'))->toHaveCount(1);

    $policy->deniedId = $idA;
    expect(fn() => $vault->resolveMany($reader, [$a, $b]))->toThrow(VaultException::class);
    expect($search->searchExact($reader, 'city', '東京'))->toBe([]);
    $vault->revoke($this->admin, $b);
    $vault->erase($this->admin, $b);

    $fields = ['city', 'building'];
    expect($policy->requests)->toBe([
        [$this->admin, Operation::Issue, 'address', null, $fields],
        [$this->admin, Operation::Issue, 'address', null, $fields],
        [$reader, Operation::Resolve, 'address', $idA, $fields],
        [$reader, Operation::Resolve, 'address', $idB, $fields],
        [$reader, Operation::Resolve, 'address', $idA, $fields],
        [$reader, Operation::Resolve, 'address', $idB, $fields],
        [$reader, Operation::Search, 'address', null, ['building']],
        [$reader, Operation::Search, 'address', $idB, ['building']],
        [$reader, Operation::Resolve, 'address', $idB, $fields],
        [$reader, Operation::Resolve, 'address', $idA, $fields],
        [$reader, Operation::Search, 'address', null, ['city']],
        [$reader, Operation::Search, 'address', $idA, ['city']],
        [$this->admin, Operation::Revoke, 'address', $idB, $fields],
        [$this->admin, Operation::Erase, 'address', $idB, $fields],
    ]);
})->group('Azukari.Authorization.RequestConsistency');
