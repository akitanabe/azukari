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
    expect(iterator_count($search->searchExact($reader, 'building', 'B')))->toBe(1);

    $policy->deniedId = $idA;
    expect(fn() => $vault->resolveMany($reader, [$a, $b]))->toThrow(VaultException::class);
    expect(iterator_to_array($search->searchExact($reader, 'city', '東京')))->toBe([]);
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

/** @return array<string, string> Building by internal ID in database order. */
function issue_search_candidates(PDO $pdo, AccessContext $admin): array
{
    $writer = indexed_vault($pdo);
    $keys = address_keys();
    $byHash = [];
    foreach (['A', 'B', 'C', 'D'] as $building) {
        $token = $writer->issue($admin, ['city' => '東京', 'building' => $building]);
        $byHash[$token->lookupHash($keys->tokenKey($keys->activeTokenKeyVersion()))] = $building;
    }
    $records = $pdo->query('SELECT id, token_hash FROM vault_tokens ORDER BY id')->fetchAll(PDO::FETCH_KEY_PAIR);
    return array_map(static fn(string $hash): string => $byHash[$hash], $records);
}

it('returns each authorized ID in order using its own Resolve fields for the same caller', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $records = issue_search_candidates($this->pdo, $this->admin);
    [$first, $skip, $deny, $last] = array_keys($records);
    $reader = new AccessContext('reader');
    $seen = [];
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy
        ->method('authorize')
        ->willReturnCallback(static function (AccessRequest $request) use (
            &$seen,
            $skip,
            $deny,
            $last,
        ): AccessDecision {
            $id = $request->vaultId;
            $seen[] = [$request->context, $request->operation, $request->schema, $id, $request->fields];
            if ($request->operation === Operation::Search) {
                return new AccessDecision(true, ['city' => $id === $skip ? Disclosure::Masked : Disclosure::Full]);
            }
            $fields = ['building' => Disclosure::Full];
            if ($id === $last) {
                $fields['city'] = Disclosure::Full;
            }
            return new AccessDecision($id !== $deny, $fields);
        });
    $stream = indexed_vault_search($this->database->connect(), $policy)->searchExact($reader, 'city', '東京');
    expect($seen)->toBe([]);
    $matches = iterator_to_array($stream);
    $find = static fn(?string $id): array => [$reader, Operation::Search, 'address', $id, ['city']];
    $read = static fn(string $id): array => [$reader, Operation::Resolve, 'address', $id, ['city', 'building']];
    expect($seen)->toBe([
        $find(null),
        $find($first),
        $read($first),
        $find($skip),
        $find($deny),
        $read($deny),
        $find($last),
        $read($last),
    ]);
    expect($matches)
        ->toHaveCount(2)
        ->and($matches[0]->read('building')->value)
        ->toBe($records[$first])
        ->and($matches[0]->read('city')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($matches[1]->read('building')->value)
        ->toBe($records[$last])
        ->and($matches[1]->read('city')->value)
        ->toBe('東京');
})->group(
    'Azukari.Search.AuthorizedSearch',
    'Azukari.Authorization.RequestConsistency',
    'Azukari.Search.SearchCompleteness',
    'Azukari.Search.StreamingSearch',
);
