<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

use Azukari\Core\VaultException;

/** @internal Validate the schema before any record can be issued. */
final class SchemaValidator
{
    /**
     * @param array<array-key, bool> $nullable
     * @param array<array-key, mixed> $blindIndexes
     * @return array<string, array<string, SearchIndex>>
     */
    public static function validate(string $name, array $nullable, ?string $referenceKey, array $blindIndexes): array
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

        if (!array_is_list($blindIndexes)) {
            throw new VaultException();
        }
        $indexes = [];
        foreach ($blindIndexes as $index) {
            if (
                !$index instanceof SearchIndex
                || !array_key_exists($index->field, $nullable)
                || ($indexes[$index->field][$index->mode->name] ?? null) !== null
            ) {
                throw new VaultException();
            }
            $indexes[$index->field][$index->mode->name] = $index;
        }

        return $indexes;
    }
}
