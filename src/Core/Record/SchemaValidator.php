<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

use Azukari\Core\VaultException;

/** @internal Validate the schema before any record can be issued. */
final class SchemaValidator
{
    /**
     * @param array<array-key, bool> $nullable
     * @param list<string> $blindIndexes
     */
    public static function validate(string $name, array $nullable, ?string $referenceKey, array $blindIndexes): void
    {
        $fields = array_keys($nullable);
        if (preg_match('/\A[a-z][a-z0-9_]*\z/', $name) !== 1 || $fields === []) {
            throw new VaultException();
        }

        // PHP converts integer-like array keys to int. JSON object decoding rejects a leading NUL.
        foreach ($fields as $field) {
            if (!is_string($field) || str_starts_with($field, "\0") || preg_match('//u', $field) !== 1) {
                throw new VaultException();
            }
        }

        if ($referenceKey !== null && ($nullable[$referenceKey] ?? null) !== false) {
            throw new VaultException();
        }

        if (count(array_intersect($fields, $blindIndexes)) !== count($blindIndexes)) {
            throw new VaultException();
        }
    }
}
