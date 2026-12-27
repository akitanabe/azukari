<?php

declare(strict_types=1);

namespace Azukari\Core;

use Azukari\Core\Authorization\AccessContext;
use Azukari\Core\Authorization\Operation;
use Azukari\Core\Authorization\TokenAnchorAccessRequest;
use Azukari\Core\Authorization\TokenAnchorAuthorizer;
use Azukari\Core\Authorization\TokenAnchorOperation;
use Azukari\Core\Cryptography\BlindIndex;
use Azukari\Core\Cryptography\PayloadContext;
use Azukari\Core\Storage\TokenAnchorStore;
use SensitiveParameter;

/** @internal */
trait VaultIssuance
{
    /**
     * Issue an immutable record after checking permission to write the schema.
     *
     * @param array<string, mixed> $value
     */
    public function issue(AccessContext $context, #[SensitiveParameter] array $value): Token
    {
        return $this->issueRecord($context, $value, null);
    }

    /**
     * The binding is permanent. Falling back to issue() would leave the record
     * accessible after anchor revocation.
     *
     * @param array<string, mixed> $value
     */
    public function issueWithAnchor(
        AccessContext $context,
        #[SensitiveParameter]
        TokenAnchor $anchor,
        #[SensitiveParameter]
        array $value,
    ): Token {
        return $this->issueRecord($context, $value, $anchor);
    }

    /** @param array<string, mixed> $value */
    private function issueRecord(
        AccessContext $context,
        #[SensitiveParameter]
        array $value,
        #[SensitiveParameter]
        ?TokenAnchor $anchor,
    ): Token {
        return VaultException::run(function () use ($context, $value, $anchor): Token {
            $store = $this->store;
            $store->requireOutsideTransaction();
            $this->authorize($context, Operation::Issue, null);
            if (
                $anchor !== null
                && (!$store instanceof TokenAnchorStore || !$this->authorizer instanceof TokenAnchorAuthorizer)
            ) {
                throw new VaultException();
            }
            $values = $this->schema->normalize($value);
            $plaintext = json_encode($values, JSON_THROW_ON_ERROR);
            $tokenKeyVersion = $this->keys->activeTokenKeyVersion();
            $tokenKey = $this->keys->tokenKey($tokenKeyVersion);
            if ($anchor !== null) {
                $row = $store->findAnchor($anchor->lookupHash($tokenKey), $tokenKeyVersion);
                $anchorId = $row['id'];
                $request = new TokenAnchorAccessRequest(
                    $context,
                    TokenAnchorOperation::Add,
                    $anchorId,
                    $this->schema->name,
                );
                if ($row['revoked_at'] !== null || !$this->authorizer->authorizeAnchor($request)) {
                    throw new VaultException();
                }
            }
            $token = new Token(bin2hex(random_bytes(32)));
            $id = bin2hex(random_bytes(16));
            $tokenHash = $token->lookupHash($tokenKey);
            $encrypted = $this->encryptPayload($id, $plaintext);
            $tags = $this->indexKeys === null
                ? []
                : BlindIndex::tags($this->indexKeys->indexKey(), $this->schema, $values);
            if ($anchor !== null) {
                $lookup = ['id' => $id, 'hash' => $tokenHash, 'keyVersion' => $tokenKeyVersion];
                $store->insertWithAnchor($anchorId, $lookup, $encrypted, $tags);
                return $token;
            }
            if ($this->indexStore !== null) {
                $this->indexStore->insert($id, $tokenHash, $tokenKeyVersion, $encrypted, $tags);
                return $token;
            }
            $store->insert($id, $tokenHash, $tokenKeyVersion, $encrypted);

            return $token;
        });
    }

    /** @return array{bytes: string, keyVersion: string, formatVersion: int} */
    private function encryptPayload(string $id, #[SensitiveParameter] string $plaintext): array
    {
        $keyVersion = $this->keys->activeDataKeyVersion();
        $key = $this->keys->dataKey($keyVersion);
        $formatVersion = $this->cipher->formatVersion();
        $payloadContext = new PayloadContext($id, $this->schema->name, $formatVersion, $keyVersion);
        $this->store->reserveEncryptionAttempt($keyVersion);
        $payload = $this->cipher->encrypt($plaintext, $key, $payloadContext->associatedData());

        return [
            'bytes' => $payload,
            'keyVersion' => $keyVersion,
            'formatVersion' => $formatVersion,
        ];
    }
}
