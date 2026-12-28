<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\TokenAnchorAccessRequest;
use Azukari\Core\Authorization\TokenAnchorAuthorizer;
use Azukari\Core\Authorization\TokenAnchorOperation;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Cryptography\VaultKeyProvider;
use Azukari\Core\Record\Schema;
use Azukari\Core\TokenAnchor;
use Azukari\Core\TokenAnchorManager;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

beforeEach(function (): void {
    $this->policy = new class implements TokenAnchorAuthorizer {
        public array $requests = [];

        public function authorizeAnchor(TokenAnchorAccessRequest $request): bool
        {
            $this->requests[] = [$request->context, $request->operation, $request->anchorId, $request->schema];
            return match ($request->context->subjectId) {
                'admin' => true,
                'withdrawal' => $request->operation === TokenAnchorOperation::Revoke,
                'operator' => $request->operation === TokenAnchorOperation::Add,
                default => false,
            };
        }
    };
    $this->database->migrateAnchors($this->pdo);
    $schema = AddressVault::schema();
    $store = vault_store($this->pdo, $schema);
    $this->anchors = new TokenAnchorManager($store, $this->policy, address_keys());
    $this->addresses = anchored_vault($this->pdo, $schema, $this->policy);
})->with('databases');

it('checks the caller and the internal anchor ID on every command, including repeated revocation', function (): void {
    $withdrawal = new AccessContext('withdrawal');
    $guest = new AccessContext('guest');
    expect(fn() => $this->anchors->create($withdrawal))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_token_anchors')->fetchColumn())
        ->toBe(0);

    $anchor = $this->anchors->create($this->admin);
    $id = $this->pdo->query('SELECT id FROM vault_token_anchors')->fetchColumn();
    $token = $this->addresses->issueWithAnchor($this->admin, $anchor, sample_address());
    expect($id)
        ->toMatch('/\A[0-9a-f]{32}\z/')
        ->and($this->pdo->query('SELECT anchor_hash FROM vault_token_anchors')->fetchColumn())
        ->toBe($anchor->lookupHash(address_keys()->tokenKey('token-1')))
        ->and($this->pdo->query('SELECT anchor_id FROM vault_tokens')->fetchColumn())
        ->toBe($id)
        ->and(fn() => $this->anchors->revoke($guest, $anchor))
        ->toThrow(VaultException::class)
        ->and($this->pdo->inTransaction())
        ->toBeFalse()
        ->and($this->addresses->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区');

    $this->anchors->revoke($withdrawal, $anchor);
    expect(fn() => $this->anchors->revoke($guest, $anchor))->toThrow(VaultException::class);
    $this->pdo->exec("UPDATE vault_token_anchors SET revoked_at = '2020-01-01T00:00:00Z'");
    $this->anchors->revoke($withdrawal, $anchor);
    expect($this->pdo->query('SELECT revoked_at FROM vault_token_anchors')->fetchColumn())
        ->toBe('2020-01-01T00:00:00Z')
        ->and($this->policy->requests)
        ->toBe([
            [$withdrawal, TokenAnchorOperation::Create, null, null],
            [$this->admin, TokenAnchorOperation::Create, null, null],
            [$this->admin, TokenAnchorOperation::Add, $id, 'address'],
            [$guest, TokenAnchorOperation::Revoke, $id, null],
            [$withdrawal, TokenAnchorOperation::Revoke, $id, null],
            [$guest, TokenAnchorOperation::Revoke, $id, null],
            [$withdrawal, TokenAnchorOperation::Revoke, $id, null],
        ]);
})->group('Azukari.Vault.TokenAnchor');

it('requires both issue and binding grants and never falls back to standalone issuance', function (): void {
    $anchor = $this->anchors->create($this->admin);
    $deny = $this->createStub(TokenAnchorAuthorizer::class);
    $deny->method('authorizeAnchor')->willReturn(false);
    $writer = anchored_vault($this->pdo, AddressVault::schema(), $deny);
    $operator = new AccessContext('operator');
    $unknown = new TokenAnchor(str_repeat('0', times: 64));

    expect(fn() => $this->addresses->issueWithAnchor($operator, $anchor, sample_address()))
        ->toThrow(VaultException::class)
        ->and(fn() => $writer->issueWithAnchor($this->admin, $anchor, sample_address()))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->vault->issueWithAnchor($this->admin, $anchor, sample_address()))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->addresses->issueWithAnchor($this->admin, $unknown, sample_address()))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->anchors->revoke($this->admin, $unknown))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(0);
})->group('Azukari.Vault.TokenAnchor');

it('keeps the original disclosure for issued readers but denies new access after anchor revocation', function (): void {
    $anchor = $this->anchors->create($this->admin);
    $token = $this->addresses->issueWithAnchor($this->admin, $anchor, sample_address());
    $reader = address_vault($this->database->connect());
    $record = $reader->resolve(new AccessContext('operator'), $token);

    $this->anchors->revoke($this->admin, $anchor);
    expect(fn() => $reader->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->addresses->issueWithAnchor($this->admin, $anchor, sample_address()))
        ->toThrow(VaultException::class)
        ->and($record->read('postal_code')->value)
        ->toBe('100-****');
})->group('Azukari.Vault.TokenAnchor');

it('keeps anchor and individual permissions independent, even for an empty or revoked anchor', function (): void {
    $anchor = $this->anchors->create($this->admin);
    $first = $this->addresses->issueWithAnchor($this->admin, $anchor, sample_address());
    $this->addresses->erase($this->admin, $first);
    $token = $this->addresses->issueWithAnchor($this->admin, $anchor, sample_address());
    $sibling = $this->addresses->issueWithAnchor($this->admin, $anchor, sample_address());
    $this->addresses->revoke($this->admin, $token);
    $withdrawal = new AccessContext('withdrawal');
    expect(fn() => $this->addresses->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and($this->addresses->resolve($this->admin, $sibling)->read('city')->value)
        ->toBe('千代田区')
        ->and(fn() => $this->addresses->resolve($withdrawal, $sibling))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->addresses->revoke($withdrawal, $sibling))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->addresses->erase($withdrawal, $sibling))
        ->toThrow(VaultException::class);

    $this->anchors->revoke($withdrawal, $anchor);
    $this->addresses->erase($this->admin, $token);
    $this->addresses->erase($this->admin, $sibling);
    $this->anchors->revoke($withdrawal, $anchor);
    $this->anchors->revoke($withdrawal, $this->anchors->create($this->admin));
    expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and(
            (int) $this->pdo
                ->query('SELECT COUNT(*) FROM vault_token_anchors WHERE revoked_at IS NOT NULL')
                ->fetchColumn(),
        )
        ->toBe(2);
})->group('Azukari.Vault.TokenAnchor');

it('revokes across schemas while retaining ciphertext, indexes and all individual states', function (): void {
    $this->database->migrateContact($this->pdo);
    $this->database->migrateIndexes($this->pdo);
    $other = $this->database->connect();
    $anchor = $this->anchors->create($this->admin);
    $id = $this->pdo->query('SELECT id FROM vault_token_anchors')->fetchColumn();
    $second = $this->anchors->create($this->admin);
    $addresses = anchored_vault($other, indexed_schema(), $this->policy);
    $contacts = anchored_vault($other, new Schema('contact', ['phone' => false], referenceKey: null), $this->policy);
    $contact = $contacts->issueWithAnchor($this->admin, $anchor, ['phone' => '0123']);
    expect($this->policy->requests[2])->toBe([$this->admin, TokenAnchorOperation::Add, $id, 'contact']);

    $data = ['city' => '東京', 'building' => 'A'];
    $a = $addresses->issueWithAnchor($this->admin, $anchor, $data);
    $b = $addresses->issueWithAnchor($this->admin, $second, ['building' => 'B'] + $data);
    $c = $addresses->issue($this->admin, ['building' => 'C'] + $data);
    $search = indexed_vault_search($other);
    $batch = $addresses->resolveMany($this->admin, [$c, $a, $b, $a]);
    expect(array_map(fn($record) => $record->read('building')->value, $batch))
        ->toBe(['C', 'A', 'B', 'A'])
        ->and($contacts->resolve($this->admin, $contact)->read('phone')->value)
        ->toBe('0123')
        ->and(iterator_count($search->searchExact($this->admin, 'city', '東京')))
        ->toBe(3);

    $rows = static fn(): array => [
        $other->query('SELECT * FROM vault_tokens ORDER BY id')->fetchAll(PDO::FETCH_ASSOC),
        $other->query('SELECT * FROM address_vault ORDER BY vault_id')->fetchAll(PDO::FETCH_ASSOC),
        $other->query('SELECT * FROM contact_vault')->fetchAll(PDO::FETCH_ASSOC),
        $other->query('SELECT * FROM vault_blind_indexes ORDER BY vault_id, tag')->fetchAll(PDO::FETCH_ASSOC),
    ];
    $individual = $addresses->issueWithAnchor($this->admin, $anchor, ['building' => 'D'] + $data);
    $addresses->revoke($this->admin, $individual);
    $before = $rows();
    $this->anchors->revoke($this->admin, $anchor);

    expect($rows())
        ->toBe($before)
        ->and(fn() => $contacts->resolve($this->admin, $contact))
        ->toThrow(VaultException::class)
        ->and(fn() => $addresses->resolveMany($this->admin, [$c, $a, $b]))
        ->toThrow(VaultException::class)
        ->and($addresses->resolve($this->admin, $b)->read('building')->value)
        ->toBe('B')
        ->and($addresses->resolve($this->admin, $c)->read('building')->value)
        ->toBe('C');
    $matches = iterator_to_array($search->searchExact($this->admin, 'city', '東京'));
    expect(array_map(fn($record) => $record->read('building')->value, $matches))->toEqualCanonicalizing(['B', 'C']);
})->group('Azukari.Vault.TokenAnchor');

it('rejects dangling anchor references before per-record authorization or disclosure', function (): void {
    $this->database->migrateIndexes($this->pdo);
    $schema = indexed_schema();
    $anchor = $this->anchors->create($this->admin);
    $writer = anchored_vault($this->pdo, $schema, $this->policy);
    $token = $writer->issueWithAnchor($this->admin, $anchor, ['city' => '東京', 'building' => null]);

    $sqlite = $this->pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite';
    $this->pdo->exec($sqlite ? 'PRAGMA foreign_keys = OFF' : 'SET FOREIGN_KEY_CHECKS = 0');
    try {
        $this->pdo->exec('DELETE FROM vault_token_anchors');
    } finally {
        $this->pdo->exec($sqlite ? 'PRAGMA foreign_keys = ON' : 'SET FOREIGN_KEY_CHECKS = 1');
    }
    $seen = [];
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy
        ->method('authorize')
        ->willReturnCallback(static function (AccessRequest $request) use (&$seen): AccessDecision {
            $seen[] = [$request->operation, $request->vaultId];
            return address_authorizer()->authorize($request);
        });
    $reader = new Vault(vault_store($this->pdo, $schema), $schema, $policy, address_keys());
    $search = indexed_vault_search($this->pdo, $policy);
    expect($this->pdo->query('SELECT anchor_id FROM vault_tokens')->fetchColumn())
        ->toBeString()
        ->and(fn() => $reader->resolve($this->admin, $token))
        ->toThrow(VaultException::class)
        ->and(fn() => $reader->resolveMany($this->admin, [$token]))
        ->toThrow(VaultException::class)
        ->and(iterator_to_array($search->searchExact($this->admin, 'city', '東京')))
        ->toBe([])
        ->and($seen)
        ->toBe([[Operation::Search, null]]);
})->group('Azukari.Vault.TokenAnchor');

it('rejects an in-flight issue when a second connection commits revocation before insertion', function (): void {
    $anchor = $this->anchors->create($this->admin);
    $schema = AddressVault::schema();
    $other = $this->database->connect();
    $manager = new TokenAnchorManager(vault_store($other, $schema), $this->policy, address_keys());
    $keys = address_keys(fn() => $manager->revoke($this->admin, $anchor));
    $writer = new Vault(vault_store($this->pdo, $schema), $schema, combined_authorizer($this->policy), $keys);
    expect(fn() => $writer->issueWithAnchor($this->admin, $anchor, sample_address()))
        ->toThrow(VaultException::class)
        ->and($other->query('SELECT revoked_at FROM vault_token_anchors')->fetchColumn())
        ->toBeString()
        ->and((int) $other->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and((int) $other->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(0)
        ->and($this->pdo->inTransaction())
        ->toBeFalse();
})->group('Azukari.Vault.TokenAnchor');

it('covers an issue committed by another connection while revocation is starting', function (): void {
    $anchor = $this->anchors->create($this->admin);
    $schema = AddressVault::schema();
    $writer = anchored_vault($this->database->connect(), $schema, $this->policy);
    $keys = $this->createStub(VaultKeyProvider::class);
    $keys->method('activeTokenKeyVersion')->willReturn('token-1');
    $keys->method('tokenKey')->willReturnCallback(function (string $version) use ($writer, $anchor, &$token): string {
        $token = $writer->issueWithAnchor($this->admin, $anchor, sample_address());
        return address_keys()->tokenKey($version);
    });
    $manager = new TokenAnchorManager(vault_store($this->pdo, $schema), $this->policy, $keys);
    $manager->revoke($this->admin, $anchor);
    expect($this->pdo->query('SELECT COUNT(*) FROM vault_tokens WHERE revoked_at IS NULL')->fetchColumn())
        ->toBe(1)
        ->and(fn() => $writer->resolve($this->admin, $token))
        ->toThrow(VaultException::class);
})->group('Azukari.Vault.TokenAnchor');

it('rolls back an incomplete indexed issue and allows a fresh attempt for the same anchor', function (): void {
    $anchor = $this->anchors->create($this->admin);
    $writer = anchored_vault($this->pdo, indexed_schema(), $this->policy);
    $data = ['city' => '東京', 'building' => null];
    $other = $this->database->connect();
    expect(fn() => $writer->issueWithAnchor($this->admin, $anchor, $data))
        ->toThrow(VaultException::class)
        ->and($this->pdo->inTransaction())
        ->toBeFalse()
        ->and((int) $other->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and((int) $other->query('SELECT COUNT(*) FROM address_vault')->fetchColumn())
        ->toBe(0)
        ->and((int) $other->query('SELECT attempts FROM vault_encryption_usage')->fetchColumn())
        ->toBe(1);

    $this->database->migrateIndexes($this->pdo);
    $writer->issueWithAnchor($this->admin, $anchor, $data);
    expect(iterator_count(indexed_vault_search($other)->searchExact($this->admin, 'city', '東京')))->toBe(1);
})->group('Azukari.Vault.TokenAnchor');

it('rejects anchor commands in a caller transaction without rolling it back', function (): void {
    $anchor = $this->anchors->create($this->admin);
    $this->pdo->beginTransaction();
    try {
        expect(fn() => $this->anchors->create($this->admin))
            ->toThrow(VaultException::class)
            ->and(fn() => $this->addresses->issueWithAnchor($this->admin, $anchor, sample_address()))
            ->toThrow(VaultException::class)
            ->and(fn() => $this->anchors->revoke($this->admin, $anchor))
            ->toThrow(VaultException::class)
            ->and($this->pdo->inTransaction())
            ->toBeTrue()
            ->and($this->policy->requests)
            ->toHaveCount(1);
    } finally {
        if ($this->pdo->inTransaction()) {
            $this->pdo->rollBack();
        }
    }
})->group('Azukari.Vault.TokenAnchor');

it('leaves the anchor usable from another connection when revocation fails', function (): void {
    $anchor = $this->anchors->create($this->admin);
    $before = $this->addresses->issueWithAnchor($this->admin, $anchor, sample_address());
    $other = $this->database->connect();
    $writer = anchored_vault($other, AddressVault::schema(), $this->policy);
    // SQLite's ABORT would undo the UPDATE itself and hide a missing rollback in the store.
    $this->pdo->exec(
        $this->pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
            ? "CREATE TRIGGER reject_revoke AFTER UPDATE ON vault_token_anchors BEGIN SELECT RAISE(FAIL, 'test'); END"
            : 'ALTER TABLE vault_token_anchors ADD CONSTRAINT reject_revoke CHECK (revoked_at IS NULL)',
    );

    expect(fn() => $this->anchors->revoke($this->admin, $anchor))
        ->toThrow(VaultException::class)
        ->and($this->pdo->inTransaction())
        ->toBeFalse()
        ->and($other->query('SELECT revoked_at FROM vault_token_anchors')->fetchColumn())
        ->toBeNull()
        ->and($writer->resolve($this->admin, $before)->read('city')->value)
        ->toBe('千代田区');
    $after = $writer->issueWithAnchor($this->admin, $anchor, sample_address());
    expect($this->addresses->resolve($this->admin, $after)->read('city')->value)->toBe('千代田区');
})->group('Azukari.Vault.TokenAnchor');
