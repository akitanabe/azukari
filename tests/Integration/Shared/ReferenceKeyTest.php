<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\TokenAnchorAuthorizer;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\DisclosureValue;
use Azukari\Core\Record\ProtectedRecord;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\SearchIndex;
use Azukari\Core\Record\ValueState;
use Azukari\Core\TokenAnchorManager;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Core\VaultSearch;

beforeEach(function (): void {
    $this->database->migrateIndexes($this->pdo);
    $this->database->migrateAnchors($this->pdo);
    $this->schema = new Schema(
        'address',
        ['city' => false, 'address_id' => false],
        referenceKey: 'address_id',
        masks: ['address_id' => static fn(string $id): string => $id[0] . '***'],
        blindIndexes: [SearchIndex::exact('city')],
    );
    $this->store = vault_store($this->pdo, $this->schema);
    $policy = $this->createStub(TokenAnchorAuthorizer::class);
    $policy->method('authorizeAnchor')->willReturn(true);
    $this->anchors = new TokenAnchorManager($this->store, $policy, address_keys());
    $this->addresses = anchored_vault($this->pdo, $this->schema, $policy);
})->with('databases');

it('requires the reference value on both issuance paths', function (string $_database, array $input): void {
    $anchor = $this->anchors->create($this->admin);

    expect(fn() => $this->addresses->issue($this->admin, $input))
        ->toThrow(VaultException::class)
        ->and(fn() => $this->addresses->issueWithAnchor($this->admin, $anchor, $input))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0);
})->with([
    'missing' => [['city' => 'Tokyo']],
    'null' => [['city' => 'Tokyo', 'address_id' => null]],
])->group('Azukari.Record.ReferenceKey');

it('shares the authorized field disclosure and decryption across reads of each protected record', function (
    string $_database,
    DisclosureValue $expected,
): void {
    $token = $this->addresses->issue($this->admin, ['city' => 'Tokyo', 'address_id' => 'A123']);
    $policy = $this->createStub(VaultAuthorizer::class);
    $policy->method('authorize')->willReturn(new AccessDecision(true, [
        'city' => Disclosure::Full,
        'address_id' => $expected->disclosure,
    ]));
    $reads = 0;
    $keys = address_keys(static function () use (&$reads): void {
        ++$reads;
    });
    $vault = new Vault($this->store, $this->schema, $policy, $keys);
    $search = new VaultSearch($this->store, $this->schema, $policy, $keys);

    $single = $vault->resolve($this->admin, $token);
    [$batch] = $vault->resolveMany($this->admin, [$token]);
    $match = $search->searchExact($this->admin, 'city', 'Tokyo')->current();
    expect($reads)->toBe(1);
    foreach ([$single, $batch, $match] as $record) {
        expect($record)
            ->toBeInstanceOf(ProtectedRecord::class)
            ->and($record->reference())
            ->toEqual($expected)
            ->toBe($record->read('address_id'));
    }
    expect($reads)->toBe(3);
})->with([
    'full' => new DisclosureValue(Disclosure::Full, ValueState::Present, 'A123'),
    'masked' => new DisclosureValue(Disclosure::Masked, ValueState::Present, 'A***'),
    'denied' => new DisclosureValue(Disclosure::Denied, ValueState::Unavailable),
])->group('Azukari.Record.ReferenceKey');

it('returns null without decrypting only when the reference key is disabled', function (): void {
    $schema = new Schema('address', ['city' => false], referenceKey: null);
    $writer = new Vault($this->store, $schema, address_authorizer(), address_keys());
    $token = $writer->issue($this->admin, ['city' => 'Tokyo']);
    $keys = address_keys(static fn() => throw new RuntimeException());
    $reader = new Vault($this->store, $schema, address_authorizer(), $keys);

    expect($reader->resolve($this->admin, $token)->reference())->toBeNull();
    $record = $this->addresses->resolve($this->admin, $token);
    expect($record->reference())
        ->toEqual(new DisclosureValue(Disclosure::Full, ValueState::Missing))
        ->toBe($record->read('address_id'));
})->group('Azukari.Record.ReferenceKey');

it('does not create a search index for a reference key implicitly', function (): void {
    $this->addresses->issue($this->admin, ['city' => 'Tokyo', 'address_id' => 'A123']);
    $search = new VaultSearch($this->store, $this->schema, address_authorizer(), address_keys());

    expect((int) $this->pdo->query('SELECT COUNT(*) FROM vault_blind_indexes')->fetchColumn())
        ->toBe(1)
        ->and(fn() => $search->searchExact($this->admin, 'address_id', 'A123')->rewind())
        ->toThrow(VaultException::class);
})->group('Azukari.Record.ReferenceKey', 'Azukari.Search.IndexSelection');

it('allows duplicate references when explicitly indexed even with an empty field name', function (): void {
    $schema = new Schema('address', ['' => false], referenceKey: '', blindIndexes: [SearchIndex::exact('')]);
    $vault = new Vault($this->store, $schema, address_authorizer(), address_keys());
    $search = new VaultSearch($this->store, $schema, address_authorizer(), address_keys());
    $vault->issue($this->admin, ['' => 'A123']);
    $vault->issue($this->admin, ['' => 'A123']);

    $matches = iterator_to_array($search->searchExact($this->admin, '', 'A123'));
    expect($matches)->toHaveCount(2)->and($matches[0]->reference()->value)->toBe('A123');
})->group('Azukari.Record.ReferenceKey');

it('applies individual and anchor revocation to new lookups while retaining earlier references', function (): void {
    $anchor = $this->anchors->create($this->admin);
    $data = ['city' => 'Tokyo', 'address_id' => 'A123'];
    $first = $this->addresses->issue($this->admin, $data);
    $second = $this->addresses->issueWithAnchor($this->admin, $anchor, $data);
    $search = new VaultSearch($this->store, $this->schema, address_authorizer(), address_keys());
    $lookup = fn() => iterator_to_array($search->searchExact($this->admin, 'city', 'Tokyo'));
    [$held, $sibling] = $this->addresses->resolveMany(new AccessContext('operator'), [$first, $second]);
    expect($lookup())->toHaveCount(2);

    $this->addresses->revoke($this->admin, $first);
    $matches = $lookup();
    expect(fn() => $this->addresses->resolve($this->admin, $first))
        ->toThrow(VaultException::class)
        ->and($matches)
        ->toHaveCount(1)
        ->and($held->reference()->disclosure)
        ->toBe(Disclosure::Denied);

    $this->anchors->revoke($this->admin, $anchor);
    expect(fn() => $this->addresses->resolveMany($this->admin, [$second]))
        ->toThrow(VaultException::class)
        ->and($lookup())
        ->toBe([])
        ->and($sibling->reference()->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($matches[0]->reference()->value)
        ->toBe('A123');
})->group('Azukari.Record.ReferenceKey');
