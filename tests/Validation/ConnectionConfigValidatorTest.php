<?php

declare(strict_types=1);

use Gatekeep\Enums\Protocol;
use Gatekeep\Validation\ConnectionConfigValidator;
use Illuminate\Validation\ValidationException;

it('accepts an oidc connection config', function () {
    $validated = app(ConnectionConfigValidator::class)->validate(Protocol::Oidc, [
        'issuer' => 'https://idp.acme.test/realms/acme',
        'client_id' => 'gatekeep-client',
        'client_secret' => 'gatekeep-secret',
        'scopes' => ['openid', 'email'],
    ]);

    expect($validated['issuer'])->toBe('https://idp.acme.test/realms/acme')
        ->and($validated['client_id'])->toBe('gatekeep-client')
        ->and($validated['client_secret'])->toBe('gatekeep-secret')
        ->and($validated['scopes'])->toBe(['openid', 'email']);
});

it('rejects an oidc issuer that is not https', function () {
    expect(fn () => app(ConnectionConfigValidator::class)->validate(Protocol::Oidc, [
        'issuer' => 'http://idp.acme.test',
        'client_id' => 'gatekeep-client',
        'client_secret' => 'gatekeep-secret',
    ]))->toThrow(ValidationException::class);
});

it('rejects an oidc config without a client secret', function () {
    expect(fn () => app(ConnectionConfigValidator::class)->validate(Protocol::Oidc, [
        'issuer' => 'https://idp.acme.test',
        'client_id' => 'gatekeep-client',
    ]))->toThrow(ValidationException::class);
});

it('accepts a saml connection config', function () {
    $validated = app(ConnectionConfigValidator::class)->validate(Protocol::Saml, [
        'idp_entity_id' => 'https://idp.acme.test/entity',
        'sso_url' => 'https://idp.acme.test/sso',
        'x509_certs' => ['cert-a'],
        'allow_idp_initiated' => false,
    ]);

    expect($validated['idp_entity_id'])->toBe('https://idp.acme.test/entity')
        ->and($validated['x509_certs'])->toBe(['cert-a'])
        ->and($validated['allow_idp_initiated'])->toBeFalse();
});

it('rejects a saml config without certificates', function () {
    expect(fn () => app(ConnectionConfigValidator::class)->validate(Protocol::Saml, [
        'idp_entity_id' => 'https://idp.acme.test/entity',
        'sso_url' => 'https://idp.acme.test/sso',
        'x509_certs' => [],
    ]))->toThrow(ValidationException::class);
});
