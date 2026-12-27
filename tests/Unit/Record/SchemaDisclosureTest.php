<?php

declare(strict_types=1);

use Azukari\Core\Record\Disclosure;
use Azukari\Core\Record\Schema;
use Azukari\Core\Record\ValueState;

it('discloses only the permitted value and presence of a field', function (
    ?Disclosure $permission,
    bool $hasMask,
    Disclosure $expected,
    array $payload,
    ValueState $state,
): void {
    $calls = [];
    $mask = static function (string $value) use (&$calls): string {
        $calls[] = $value;
        return '***';
    };
    $schema = new Schema(
        'address',
        ['building' => true],
        referenceKey: null,
        masks: $hasMask ? ['building' => $mask] : [],
    );
    $permissions = $permission === null ? [] : ['building' => $permission];
    $full = $payload['building'] ?? null;
    $field = $schema->disclose($payload, $permissions)['building'];

    expect($field->disclosure)
        ->toBe($expected)
        ->and($field->state)
        ->toBe($expected === Disclosure::Denied ? ValueState::Unavailable : $state)
        ->and($field->value)
        ->toBe(match ($expected) {
            Disclosure::Full => $full,
            Disclosure::Masked => $full === null ? null : '***',
            Disclosure::Denied => null,
        })
        ->and($calls)
        ->toBe($expected === Disclosure::Masked && $full !== null ? [$full] : []);
})
    ->with([
        'full with mask' => [Disclosure::Full, true, Disclosure::Full],
        'full without mask' => [Disclosure::Full, false, Disclosure::Full],
        'masked with mask' => [Disclosure::Masked, true, Disclosure::Masked],
        'masked without mask' => [Disclosure::Masked, false, Disclosure::Denied],
        'denied with mask' => [Disclosure::Denied, true, Disclosure::Denied],
        'denied without mask' => [Disclosure::Denied, false, Disclosure::Denied],
        'unspecified with mask' => [null, true, Disclosure::Denied],
        'unspecified without mask' => [null, false, Disclosure::Denied],
    ])
    ->with([
        'old record' => [[], ValueState::Missing],
        'explicit null' => [['building' => null], ValueState::Present],
        'empty string' => [['building' => ''], ValueState::Present],
        'nonempty string' => [['building' => '別館'], ValueState::Present],
    ])
    ->group('Azukari.Record.EffectiveDisclosure', 'Azukari.Record.DiscloseField');
