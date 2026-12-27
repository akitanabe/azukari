<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\AccessDecision;
use Azukari\Core\Authorization\AccessRequest;
use Azukari\Core\Authorization\VaultAuthorizer;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\ValueState;
use Azukari\Core\Storage\SqliteVaultStore;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

it('resolves an address with the field disclosures of the subject bound at creation', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $address = address_vault_for($this->pdo, new AccessContext('operator'))->resolve($token);
    $fullAddress = address_vault_for($this->pdo, $this->admin)->resolve($token);

    expect($address->postalCode->disclosure)
        ->toBe(Disclosure::Masked)
        ->and($address->postalCode->value)
        ->toBe('100-****')
        ->and($address->city->value)
        ->toBe('千代田区')
        ->and($address->street->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($address->building->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($fullAddress->prefecture->value)
        ->toBe('東京都')
        ->and($fullAddress->building->disclosure)
        ->toBe(Disclosure::Full)
        ->and($fullAddress->building->value)
        ->toBeNull();
})->group('Azukari.Record.ReaderLifecycle', 'Azukari.Record.DiscloseRecord');

it('defers payload authentication until reading an address property', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $this->pdo->exec('UPDATE address_vault SET payload = zeroblob(length(payload))');

    $address = address_vault_for($this->pdo, $this->admin)->resolve($token);

    expect(fn() => $address->city)->toThrow(VaultException::class);
})->group('Azukari.Record.ReaderLifecycle');

it('reuses the disclosed address fields after the first property read', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $dataKeyReads = 0;
    $onDataKeyRead = static function () use (&$dataKeyReads): void {
        $dataKeyReads++;
    };
    $addressVault = address_vault_for($this->pdo, new AccessContext('operator'), onDataKeyRead: $onDataKeyRead);
    $address = $addressVault->resolve($token);

    expect($dataKeyReads)
        ->toBe(0)
        ->and($address->city->value)
        ->toBe('千代田区')
        ->and($dataKeyReads)
        ->toBe(1)
        ->and($address->postalCode->value)
        ->toBe('100-****')
        ->and($address->street->value)
        ->toBeNull()
        ->and($address->city->value)
        ->toBe('千代田区')
        ->and($dataKeyReads)
        ->toBe(1);

    $adminAddress = address_vault_for($this->pdo, $this->admin, onDataKeyRead: $onDataKeyRead)->resolve($token);
    expect($adminAddress->street->value)
        ->toBe('千代田1-1')
        ->and($address->street->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($dataKeyReads)
        ->toBe(2);
})->group('Azukari.Record.ReaderLifecycle');

it('retains the projection when the first field requested is unknown', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $reads = 0;
    $keys = address_keys(static function () use (&$reads): void {
        ++$reads;
    });
    $schema = AddressVault::schema();
    $vault = new Vault(new SqliteVaultStore($this->pdo, $schema), $schema, address_authorizer(), $keys);
    $record = $vault->resolve(new AccessContext('operator'), $token);
    expect($reads)
        ->toBe(0)
        ->and(fn() => $record->read('unknown'))
        ->toThrow(VaultException::class)
        ->and($reads)
        ->toBe(1)
        ->and($record->read('city')->value)
        ->toBe('千代田区')
        ->and($record->read('street')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and(fn() => $record->read('unknown'))
        ->toThrow(VaultException::class)
        ->and($reads)
        ->toBe(1);
})->group('Azukari.Record.ReaderLifecycle');

it('retries a failed load and reuses the first successful projection', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $reads = 0;
    $onDataKeyRead = static function () use (&$reads): void {
        ++$reads;
        if ($reads === 1) {
            throw new RuntimeException('Temporary key provider failure');
        }
    };
    $address = address_vault_for($this->pdo, new AccessContext('operator'), onDataKeyRead: $onDataKeyRead)->resolve(
        $token,
    );
    expect(fn() => $address->city)
        ->toThrow(VaultException::class)
        ->and($reads)
        ->toBe(1)
        ->and($address->city->value)
        ->toBe('千代田区')
        ->and($address->postalCode->value)
        ->toBe('100-****')
        ->and($reads)
        ->toBe(2);
})->group('Azukari.Record.ReaderLifecycle');

it('rejects serialization of an address bound to the current request', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $address = address_vault_for($this->pdo, $this->admin)->resolve($token);
    $address->city;

    expect(fn() => serialize($address))->toThrow(VaultException::class);
});

it('rejects new resolutions after token revocation or erasure', function (string $operation): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $addressVault = address_vault_for($this->database->connect(), $this->admin);
    $address = $addressVault->resolve($token);

    $this->vault->{$operation}($this->admin, $token);

    expect(fn() => $addressVault->resolve($token))
        ->toThrow(VaultException::class)
        ->and($address->city->value)
        ->toBe('千代田区');
})->with(['revoke', 'erase'])->group('Azukari.Record.ReaderLifecycle');

it('uses the field permissions decided when each address is resolved', function (): void {
    $authorizer = new class implements VaultAuthorizer {
        public Disclosure $city = Disclosure::Full;

        public function authorize(AccessRequest $request): AccessDecision
        {
            return new AccessDecision(true, ['city' => $this->city]);
        }
    };
    $token = $this->vault->issue($this->admin, sample_address());
    $addressVault = address_vault_for($this->pdo, $this->admin, $authorizer);
    $address = $addressVault->resolve($token);

    $authorizer->city = Disclosure::Denied;

    $city = $addressVault->resolve($token)->city;
    expect($address->city->value)
        ->toBe('千代田区')
        ->and($city->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($city->value)
        ->toBeNull()
        ->and($address->city->disclosure)
        ->toBe(Disclosure::Full);
})->group('Azukari.Record.ReaderLifecycle');

it('captures referenced grants by value before the first single or batch read', function (): void {
    $authorizer = new class implements VaultAuthorizer {
        public Disclosure $city = Disclosure::Denied;

        public function authorize(AccessRequest $request): AccessDecision
        {
            return new AccessDecision(true, ['city' => &$this->city]);
        }
    };
    $token = $this->vault->issue($this->admin, sample_address());
    $schema = AddressVault::schema();
    $vault = new Vault(new SqliteVaultStore($this->pdo, $schema), $schema, $authorizer, address_keys());

    $denied = $vault->resolve($this->admin, $token);
    $authorizer->city = Disclosure::Full;
    [$full] = $vault->resolveMany($this->admin, [$token]);
    expect($denied->read('city')->disclosure)->toBe(Disclosure::Denied);
    $authorizer->city = Disclosure::Denied;
    expect($full->read('city')->value)->toBe('千代田区');
})->group('Azukari.Record.ReaderLifecycle', 'Azukari.Vault.BatchEquivalence');

it('distinguishes missing fields from stored nulls without revealing denied fields', function (): void {
    $oldSchema = new Schema('address', ['prefecture' => false, 'city' => false, 'street' => false], referenceKey: null);
    $oldVault = new Vault(
        new SqliteVaultStore($this->pdo, $oldSchema),
        $oldSchema,
        address_authorizer(),
        address_keys(),
    );
    $oldData = array_diff_key(sample_address(), ['building' => true, 'postal_code' => true]);
    $oldToken = $oldVault->issue($this->admin, $oldData);
    $currentToken = $this->vault->issue($this->admin, sample_address());

    $admin = address_vault_for($this->pdo, $this->admin);
    $oldAddress = $admin->resolve($oldToken);
    $currentAddress = $admin->resolve($currentToken);
    expect($oldAddress->city->value)
        ->toBe('千代田区')
        ->and($oldAddress->building->disclosure)
        ->toBe(Disclosure::Full)
        ->and($oldAddress->building->state)
        ->toBe(ValueState::Missing)
        ->and($oldAddress->building->value)
        ->toBeNull()
        ->and($currentAddress->building->state)
        ->toBe(ValueState::Present)
        ->and($currentAddress->building->value)
        ->toBeNull();

    $operator = address_vault_for($this->pdo, new AccessContext('operator'));
    $oldDisclosure = $operator->resolve($oldToken);
    $currentDisclosure = $operator->resolve($currentToken);
    expect($oldDisclosure->postalCode->disclosure)
        ->toBe(Disclosure::Masked)
        ->and($oldDisclosure->postalCode->state)
        ->toBe(ValueState::Missing)
        ->and($oldDisclosure->postalCode->value)
        ->toBeNull()
        ->and($currentDisclosure->postalCode->state)
        ->toBe(ValueState::Present)
        ->and($oldDisclosure->building->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($oldDisclosure->building->state)
        ->toBe(ValueState::Unavailable)
        ->and($oldDisclosure->building->value)
        ->toBeNull()
        ->and($oldDisclosure->building)
        ->toEqual($currentDisclosure->building)
        ->and(fn() => $this->vault->issue($this->admin, $oldData))
        ->toThrow(VaultException::class);
})->group('Azukari.Record.DiscloseRecord', 'Azukari.Record.Normalize');
