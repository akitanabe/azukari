<?php

declare(strict_types=1);

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\ProtectedRecord;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\ValueState;
use Azukari\Core\Token;
use Azukari\Core\Vault;
use Azukari\Core\VaultException;
use Azukari\Example\AddressVault;

beforeEach()->with('databases');

it('returns the issued value to an authorized subject across connections', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    expect($this->pdo->query('SELECT id FROM vault_tokens')->fetchColumn())->toMatch('/^[0-9a-f]{32}$/');
    $otherVault = address_vault($this->database->connect());
    $result = $otherVault->resolve($this->admin, new Token($token->value));
    expect($result)->toBeInstanceOf(ProtectedRecord::class);

    foreach (sample_address() as $field => $value) {
        $resolved = $result->read($field);
        expect($resolved->disclosure)->toBe(Disclosure::Full)->and($resolved->value)->toBe($value);
    }
})->group('Azukari.Vault.TokenLookup', 'Azukari.Vault.IssueConsistency');

it('preserves the original lookup when an insert repeats a token hash', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $hash = $this->pdo->query('SELECT token_hash FROM vault_tokens')->fetchColumn();
    $store = vault_store($this->pdo, AddressVault::schema());
    $payload = ['bytes' => 'unused', 'keyVersion' => 'data-1', 'formatVersion' => 1];

    expect(fn() => $store->insert(bin2hex(random_bytes(16)), $hash, 'token-1', $payload))
        ->toThrow(PDOException::class)
        ->and($this->vault->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区')
        ->and($this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(1);
})->group('Azukari.Vault.TokenLookup');

it('issues and resolves records using the configured payload format', function (): void {
    $cipher = alternate_payload_cipher();
    $schema = AddressVault::schema();
    $writer = new Vault(vault_store($this->pdo, $schema), $schema, address_authorizer(), address_keys(), $cipher);
    $token = $writer->issue($this->admin, sample_address());
    $reader = AddressVault::create(
        vault_store($this->database->connect(), $schema),
        address_authorizer(),
        address_keys(),
        $this->admin,
        $cipher,
    );

    expect($reader->resolve($token)->city->value)
        ->toBe('千代田区')
        ->and(fn() => $this->vault->resolve($this->admin, $token)->read('city'))
        ->toThrow(VaultException::class);
})->group('Azukari.Record.PayloadVersion');

it('rejects a store configured for a different schema', function (): void {
    $store = vault_store($this->pdo, new Schema('other', ['city' => false], referenceKey: null));

    expect(fn() => address_vault($this->pdo, store: $store))->toThrow(VaultException::class);
})->group('Azukari.Vault.IssueConsistency');

it('leaves no token after rejected issuance', function (string $_database, string $subject, array $data): void {
    expect(fn() => $this->vault->issue(new AccessContext($subject), $data))
        ->toThrow(VaultException::class)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())
        ->toBe(0)
        ->and((int) $this->pdo->query('SELECT COUNT(*) FROM vault_encryption_usage')->fetchColumn())
        ->toBe(0);
})->with([
    'invalid encoding' => ['admin', array_replace(sample_address(), ['city' => "\xFF"])],
    'empty input' => ['admin', []],
    'invalid data' => ['admin', ['city' => '千代田区']],
    'unauthorized subject' => ['operator', sample_address()],
])->group('Azukari.Vault.Issue', 'Azukari.Storage.EncryptionUsage');

it('returns only the allowed disclosures and preserves the distinction between denied and null', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $result = $this->vault->resolve(new AccessContext('operator'), $token);

    expect($result->read('postal_code')->disclosure)
        ->toBe(Disclosure::Masked)
        ->and($result->read('postal_code')->value)
        ->toBe('100-****')
        ->and($result->read('city')->value)
        ->toBe('千代田区')
        ->and($result->read('street')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($result->read('street')->state)
        ->toBe(ValueState::Unavailable)
        ->and($result->read('street')->value)
        ->toBeNull()
        ->and($result->read('building')->disclosure)
        ->toBe(Disclosure::Denied)
        ->and($this->vault->resolve($this->admin, $token)->read('building')->disclosure)
        ->toBe(Disclosure::Full);
})->group('Azukari.Record.EffectiveDisclosure', 'Azukari.Record.DiscloseField');

it('rejects resolution by an unauthorized subject', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());

    expect(fn() => $this->vault->resolve(new AccessContext('stranger'), $token))->toThrow(VaultException::class);
})->group('Azukari.Authorization.CanResolve', 'Azukari.Vault.Resolve');

it('fails closed when stored ciphertext fails authentication', function (): void {
    $token = $this->vault->issue($this->admin, sample_address());
    $length = (int) $this->pdo->query('SELECT LENGTH(payload) FROM address_vault')->fetchColumn();
    $update = $this->pdo->prepare('UPDATE address_vault SET payload = ?');
    $update->bindValue(1, str_repeat("\0", $length), PDO::PARAM_LOB);
    $update->execute();

    $record = $this->vault->resolve($this->admin, $token);
    expect(fn() => $record->read('city'))->toThrow(VaultException::class);
})->group('Azukari.Record.ReaderLifecycle');

it('rejects issuance after the data key reaches its encryption limit across connections', function (): void {
    $this->pdo->exec("INSERT INTO vault_encryption_usage (key_version, attempts) VALUES ('data-1', 16777215)");
    $otherVault = address_vault($this->database->connect());
    $token = $otherVault->issue($this->admin, sample_address());

    expect(fn() => $this->vault->issue($this->admin, sample_address()))
        ->toThrow(VaultException::class)
        ->and($this->vault->resolve($this->admin, $token)->read('city')->value)
        ->toBe('千代田区');
    expect($this->pdo->query('SELECT COUNT(*) FROM vault_tokens')->fetchColumn())->toBe(1);
    $store = vault_store($this->pdo, indexed_schema());
    $store->reserveEncryptionAttempt('data-2');
    $store->reserveEncryptionAttempt('data-2');
    expect(
        $this->pdo
            ->query('SELECT key_version, attempts FROM vault_encryption_usage ORDER BY key_version')
            ->fetchAll(PDO::FETCH_KEY_PAIR),
    )->toBe(['data-1' => 16_777_216, 'data-2' => 2]);
})->group('encryption-limit', 'Azukari.Storage.EncryptionUsage');

it('rejects a store connection that would silently ignore SQL failures', function (): void {
    $connection = $this->database->connect();
    $connection->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);

    expect(fn() => address_vault($connection))->toThrow(VaultException::class);
})->group('Azukari.Storage.ConnectionValidity');
