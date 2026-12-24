<?php

declare(strict_types=1);

namespace Azukari\Core\Record;

use Azukari\Core\VaultException;
use Closure;
use SensitiveParameter;

final readonly class Schema
{
    /**
     * @param non-empty-array<string, bool> $nullable Fields of this schema and whether each may be null.
     * @param array<string, Closure(string): string> $masks Trusted transformations configured by the application.
     * @param list<string> $blindIndexes Fields indexed for exact search on newly issued records.
     */
    public function __construct(
        public string $name,
        private array $nullable,
        private array $masks = [],
        public array $blindIndexes = [],
    ) {
        if (count(array_intersect($this->fields(), $blindIndexes)) !== count($blindIndexes)) {
            throw new VaultException();
        }

        if (preg_match('/\A[a-z][a-z0-9_]*\z/', $name) !== 1) {
            throw new VaultException();
        }
    }

    /** @return list<string> */
    public function fields(): array
    {
        return array_keys($this->nullable);
    }

    /** @return array<string, string|null> */
    public function normalize(#[SensitiveParameter] mixed $input): array
    {
        if (!is_array($input)) {
            throw new VaultException();
        }

        $result = $this->normalizeKnownFields($input);
        if (count($result) !== count($this->nullable)) {
            throw new VaultException();
        }

        return $result;
    }

    /**
     * @param array<array-key, mixed> $input
     * @return array<string, string|null>
     */
    private function normalizeKnownFields(#[SensitiveParameter] array $input): array
    {
        $result = [];
        foreach (array_intersect_key($this->nullable, $input) as $field => $nullable) {
            $value = $input[$field];
            if ($value === null ? !$nullable : !is_string($value)) {
                throw new VaultException();
            }

            $result[$field] = $value;
        }

        if (count($result) !== count($input)) {
            throw new VaultException();
        }

        return $result;
    }

    /**
     * Read every current field, including fields absent from older records.
     *
     * @param array<array-key, mixed> $payload
     * @param array<string, Disclosure> $permissions
     * @return array<string, DisclosureValue>
     */
    public function disclose(#[SensitiveParameter] array $payload, array $permissions): array
    {
        $values = $this->normalizeKnownFields($payload);
        $result = [];
        foreach ($this->fields() as $field) {
            $value = $values[$field] ?? null;
            $state = array_key_exists($field, $values) ? ValueState::Present : ValueState::Missing;
            $mask = $this->masks[$field] ?? null;
            $result[$field] = match ($permissions[$field] ?? Disclosure::Denied) {
                Disclosure::Full => new DisclosureValue(Disclosure::Full, $state, $value),
                Disclosure::Masked => $mask === null
                    ? new DisclosureValue(Disclosure::Denied, ValueState::Unavailable)
                    : new DisclosureValue(Disclosure::Masked, $state, $value === null ? null : $mask($value)),
                Disclosure::Denied => new DisclosureValue(Disclosure::Denied, ValueState::Unavailable),
            };
        }

        return $result;
    }
}
