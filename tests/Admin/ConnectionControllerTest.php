<?php

declare(strict_types=1);

use Gatekeep\Contracts\HostResolver;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Models\SsoConnectionDomain;
use Gatekeep\Tests\Support\StaticHostResolver;
use Illuminate\Support\Facades\DB;

it('stores a saml connection with the attribute map and enforcement flag without default_role', function () {
    actAsAdmin();
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.acme.test' => ['1.1.1.1'],
    ]));

    $response = $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload([
        'domains' => "acme.com\nacme.org",
        'attribute_map' => [
            'preset' => 'okta',
            'email' => 'email, login',
        ],
        'provisioning' => [
            'enforce_sso' => true,
            'allowed_domains' => 'acme.com',
            'default_role' => 'member',
        ],
        'saml' => [
            'allow_idp_initiated' => true,
            'metadata_url' => 'https://idp.acme.test/metadata',
        ],
    ]));

    $connection = SsoConnection::query()->where('name', 'Okta')->first();

    expect($connection)->not->toBeNull();

    $response->assertCreated()
        ->assertJsonPath('tenant', 'acme')
        ->assertJsonPath('message', 'Connection saved.')
        ->assertJsonPath('connection.id', $connection->id)
        ->assertJsonPath('connection.endpoints.acs_url', route('gatekeep.saml.acs', $connection))
        ->assertJsonPath('connection.endpoints.sp_metadata_url', route('gatekeep.saml.metadata', $connection))
        ->assertJsonPath('connection.values.attribute_map.preset', 'okta')
        ->assertJsonPath('connection.secret_set', false)
        ->assertJsonMissingPath('connection.values.provisioning.default_role');

    expect($connection->tenant_key)->toBe('acme')
        ->and($connection->protocol->value)->toBe('saml')
        ->and($connection->enabled)->toBeTrue()
        ->and($connection->domains)->toBe(['acme.com', 'acme.org'])
        ->and($connection->attribute_map['preset'])->toBe('okta')
        ->and($connection->attribute_map['email'])->toBe(['email', 'login'])
        ->and($connection->provisioning['enforce_sso'])->toBeTrue()
        ->and($connection->provisioning['jit'])->toBeTrue()
        ->and($connection->provisioning['allowed_domains'])->toBe(['acme.com'])
        ->and($connection->provisioning)->not->toHaveKey('default_role')
        ->and($connection->config['allow_idp_initiated'])->toBeTrue()
        ->and($connection->config['idp_entity_id'])->toBe('https://idp.acme.test/entity')
        ->and($connection->metadata_url)->toBe('https://idp.acme.test/metadata');

    $this->getJson(route('gatekeep.admin.api.connections.show', $connection))
        ->assertOk()
        ->assertJsonPath('connection.endpoints.acs_url', route('gatekeep.saml.acs', $connection))
        ->assertJsonPath('connection.endpoints.sp_metadata_url', route('gatekeep.saml.metadata', $connection))
        ->assertJsonPath('connection.values.attribute_map.preset', 'okta')
        ->assertJsonPath('connection.secret_set', false)
        ->assertJsonMissingPath('connection.values.provisioning.default_role');
});

it('stores an oidc connection without revealing the client secret', function () {
    actAsAdmin();

    $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload([
        'name' => 'Okta OIDC',
        'protocol' => 'oidc',
        'domains' => ['acme.com'],
    ]))->assertCreated()
        ->assertJsonPath('connection.secret_set', true)
        ->assertJsonPath('connection.values.oidc.client_secret', '');

    $connection = SsoConnection::query()->where('name', 'Okta OIDC')->first();

    expect($connection)->not->toBeNull()
        ->and($connection->protocol->value)->toBe('oidc')
        ->and($connection->config['client_id'])->toBe('gatekeep-client')
        ->and($connection->config['client_secret'])->toBe('gatekeep-secret')
        ->and($connection->config['scopes'])->toBe(['openid', 'email', 'profile'])
        ->and($connection->metadata_url)->toBeNull();

    expect(DB::table('sso_connections')->where('id', $connection->id)->value('config'))
        ->not->toContain('gatekeep-secret');

    $this->getJson(route('gatekeep.admin.api.connections.show', $connection))
        ->assertOk()
        ->assertDontSee('gatekeep-secret')
        ->assertJsonPath('connection.secret_set', true)
        ->assertJsonPath('connection.values.oidc.client_secret', '')
        ->assertJsonPath('connection.endpoints.oidc_callback_url', route('gatekeep.oidc.callback', $connection));
});

it('keeps the client secret when the edit form leaves it blank', function () {
    actAsAdmin();
    $connection = oidcConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->putJson(route('gatekeep.admin.api.connections.update', $connection), adminConnectionPayload([
        'name' => 'Renamed OIDC',
        'protocol' => 'oidc',
        'oidc' => [
            'client_secret' => '',
        ],
    ]))->assertOk()
        ->assertJsonPath('connection.values.name', 'Renamed OIDC')
        ->assertJsonPath('connection.secret_set', true);

    expect($connection->fresh()->name)->toBe('Renamed OIDC')
        ->and($connection->fresh()->config['client_secret'])->toBe('gatekeep-secret');
});

it('replaces the client secret when a new one is submitted', function () {
    actAsAdmin();
    $connection = oidcConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->putJson(route('gatekeep.admin.api.connections.update', $connection), adminConnectionPayload([
        'protocol' => 'oidc',
        'oidc' => [
            'client_secret' => 'rotated-secret',
        ],
    ]))->assertOk()
        ->assertDontSee('rotated-secret')
        ->assertDontSee('gatekeep-secret');

    expect($connection->fresh()->config['client_secret'])->toBe('rotated-secret');
});

it('deletes a connection belonging to the current tenant', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->deleteJson(route('gatekeep.admin.api.connections.destroy', $connection))
        ->assertNoContent();

    expect(SsoConnection::query()->whereKey($connection->id)->exists())->toBeFalse()
        ->and(SsoConnectionDomain::query()->where('domain', 'acme.com')->exists())->toBeFalse();
});

it('rejects an incomplete saml connection', function () {
    actAsAdmin();

    $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload([
        'saml' => [
            'idp_entity_id' => '',
            'sso_url' => '',
            'x509_certs' => '',
            'metadata_url' => '',
        ],
    ]))
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['saml.idp_entity_id']);

    expect(SsoConnection::query()->count())->toBe(0);
});

it('rejects a domain that another connection already owns', function () {
    actAsAdmin();
    samlConnection(['domains' => ['acme.com']]);

    $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload())
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['domains']);

    expect(SsoConnection::query()->count())->toBe(1);
});

it('does not update a connection owned by another tenant', function () {
    actAsAdmin();
    $globex = samlConnection(['tenant_key' => 'globex', 'domains' => ['globex.com'], 'name' => 'Globex']);

    $this->putJson(route('gatekeep.admin.api.connections.update', $globex), adminConnectionPayload([
        'name' => 'Taken',
    ]))->assertNotFound();

    expect($globex->fresh()->name)->toBe('Globex');
});

it('allows direct json api callers to omit the inactive protocol block', function () {
    actAsAdmin();

    $samlPayload = adminConnectionPayload([
        'name' => 'API SAML Only',
        'protocol' => 'saml',
        'domains' => ['saml-only.com'],
    ]);
    unset($samlPayload['oidc']);

    $this->postJson(route('gatekeep.admin.api.connections.store'), $samlPayload)
        ->assertCreated()
        ->assertJsonPath('connection.values.name', 'API SAML Only');

    $oidcPayload = adminConnectionPayload([
        'name' => 'API OIDC Only',
        'protocol' => 'oidc',
        'domains' => ['oidc-only.com'],
    ]);
    unset($oidcPayload['saml']);

    $this->postJson(route('gatekeep.admin.api.connections.store'), $oidcPayload)
        ->assertCreated()
        ->assertJsonPath('connection.values.name', 'API OIDC Only');
});
