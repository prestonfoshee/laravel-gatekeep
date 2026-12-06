<?php

declare(strict_types=1);

use Gatekeep\Attributes\ConfigurableAttributeMapper;
use Gatekeep\Contracts\AttributeMapper;
use Gatekeep\Models\SsoConnection;

beforeEach(function () {
    $this->mapper = app(AttributeMapper::class);
});

it('resolves the configurable mapper', function () {
    expect($this->mapper)->toBeInstanceOf(ConfigurableAttributeMapper::class);
});

it('maps the generic preset used by the saml fixtures', function () {
    $mapped = $this->mapper->map(connectionWithPreset(), [
        'email' => ['alice@acme.com'],
        'first_name' => ['Alice'],
        'last_name' => ['Adams'],
        'groups' => ['employees', 'employees', 'admins'],
    ]);

    expect($mapped->email)->toBe('alice@acme.com')
        ->and($mapped->firstName)->toBe('Alice')
        ->and($mapped->lastName)->toBe('Adams')
        ->and($mapped->groups)->toBe(['employees', 'admins'])
        ->and($mapped->attributes)->toBe([
            'email' => 'alice@acme.com',
            'first_name' => 'Alice',
            'last_name' => 'Adams',
            'groups' => ['employees', 'admins'],
        ]);
});

it('maps the okta preset', function () {
    $mapped = $this->mapper->map(connectionWithPreset('okta'), [
        'login' => ['ada@acme.com'],
        'firstName' => ['Ada'],
        'lastName' => ['Lovelace'],
        'Group' => ['security'],
    ]);

    expect($mapped->email)->toBe('ada@acme.com')
        ->and($mapped->firstName)->toBe('Ada')
        ->and($mapped->lastName)->toBe('Lovelace')
        ->and($mapped->groups)->toBe(['security']);
});

it('maps the entra claim uris', function () {
    $mapped = $this->mapper->map(connectionWithPreset('entra'), [
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress' => ['grace@acme.com'],
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname' => ['Grace'],
        'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname' => ['Hopper'],
        'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups' => ['directory', 'owners'],
    ]);

    expect($mapped->email)->toBe('grace@acme.com')
        ->and($mapped->firstName)->toBe('Grace')
        ->and($mapped->lastName)->toBe('Hopper')
        ->and($mapped->groups)->toBe(['directory', 'owners']);
});

it('maps the google preset', function () {
    $mapped = $this->mapper->map(connectionWithPreset('google'), [
        'email' => 'katherine@acme.com',
        'given_name' => 'Katherine',
        'family_name' => 'Johnson',
        'groups' => ['computers'],
    ]);

    expect($mapped->email)->toBe('katherine@acme.com')
        ->and($mapped->firstName)->toBe('Katherine')
        ->and($mapped->lastName)->toBe('Johnson')
        ->and($mapped->groups)->toBe(['computers']);
});

it('lets a connection attribute map replace the preset keys', function () {
    $connection = connectionWithPreset('okta', [
        'email' => 'custom_email',
        'groups' => ['team', 'department'],
    ]);

    $mapped = $this->mapper->map($connection, [
        'email' => ['ignored@acme.com'],
        'firstName' => ['Ada'],
        'custom_email' => ['mapped@acme.com'],
        'team' => ['red'],
        'department' => ['blue'],
    ]);

    expect($mapped->email)->toBe('mapped@acme.com')
        ->and($mapped->firstName)->toBe('Ada')
        ->and($mapped->groups)->toBe(['red', 'blue']);
});

it('ignores attribute values that are not strings', function () {
    $mapped = $this->mapper->map(connectionWithPreset(), [
        'email' => 15,
        'groups' => ['employees', 15, '   '],
    ]);

    expect($mapped->email)->toBeNull()
        ->and($mapped->groups)->toBe(['employees']);
});

it('treats an unknown preset as generic', function () {
    $mapped = $this->mapper->map(connectionWithPreset('workspace'), [
        'mail' => ['mail@acme.com'],
        'givenName' => ['Mail'],
        'surname' => ['User'],
    ]);

    expect($mapped->email)->toBe('mail@acme.com')
        ->and($mapped->firstName)->toBe('Mail')
        ->and($mapped->lastName)->toBe('User');
});

/**
 * @param  array<string, mixed>  $overrides
 */
function connectionWithPreset(?string $preset = null, array $overrides = []): SsoConnection
{
    $map = $overrides;

    if ($preset !== null) {
        $map = ['preset' => $preset] + $overrides;
    }

    return ssoConnection([
        'attribute_map' => $map === [] ? null : $map,
    ]);
}
