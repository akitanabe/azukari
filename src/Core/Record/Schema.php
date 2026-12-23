<?php

declare(strict_types=1);

namespace App\Core\Record;

use App\Core\VaultException;
use Closure;
use SensitiveParameter;

final readonly class Schema
{
    /**
     * @param non-empty-array<string, bool> $nullable Fields of this schema and whether each may be null.
     * @param array<string, Closure(string): string> $masks Trusted transformations configured by the application.
     */
    public function __construct(
        public string $name,
        private array $nullable,
        private array $masks = [],
    ) {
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
        if (!is_array($input) || count($input) !== count($this->nullable)) {
            throw new VaultException();
        }

        $result = [];
        foreach ($this->nullable as $field => $nullable) {
            if (!array_key_exists($field, $input)) {
                throw new VaultException();
            }

            $value = $input[$field];
            if (!is_string($value) && !($nullable && $value === null)) {
                throw new VaultException();
            }

            $result[$field] = $value;
        }

        return $result;
    }

    /**
     * @param array<string, string|null> $payload
     * @param array<string, Disclosure> $permissions
     * @return array<string, DisclosureValue>
     */
    public function disclose(#[SensitiveParameter] array $payload, array $permissions): array
    {
        $result = [];
        foreach ($payload as $field => $value) {
            $mask = $this->masks[$field] ?? null;
            $result[$field] = match ($permissions[$field] ?? Disclosure::Denied) {
                Disclosure::Full => new DisclosureValue(Disclosure::Full, $value),
                Disclosure::Masked => $mask === null
                    ? new DisclosureValue(Disclosure::Denied)
                    : new DisclosureValue(Disclosure::Masked, $value === null ? null : $mask($value)),
                Disclosure::Denied => new DisclosureValue(Disclosure::Denied),
            };
        }

        return $result;
    }
}
