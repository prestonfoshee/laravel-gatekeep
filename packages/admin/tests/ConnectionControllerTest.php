<?php

declare(strict_types=1);

use Gatekeep\Models\SsoConnection;
use Illuminate\Support\Facades\DB;
use Inertia\Testing\AssertableInertia as Assert;

it('renders the create form', function () {
    actAsAdmin();

    $this->get(route('gatekeep.admin.connections.create'))
        ->assertOk()
        ->assertInertia(fn (Assert $page) => $page
            ->component('Connections/Create')
            ->where('tenant', 'acme')
            ->where('actions.store', route('gatekeep.admin.connections.store')));
});

it('stores a saml connection with the attribute map and enforcement flag', function () {
    actAsAdmin();

    $response = $this->post(route('gatekeep.admin.connections.store'), adminConnectionPayload([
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

    $response->assertRedirect(route('gatekeep.admin.connections.edit', $connection));

    expect($connection->tenant_key)->toBe('acme')
        ->and($connection->protocol->value)->toBe('saml')
        ->and($connection->enabled)->toBeTrue()
        ->and($connection->domains)->toBe(['acme.com'])
        ->and($connection->attribute_map['preset'])->toBe('okta')
        ->and($connection->attribute_map['email'])->toBe(['email', 'login'])
        ->and($connection->provisioning['enforce_sso'])->toBeTrue()
        ->and($connection->provisioning['jit'])->toBeTrue()
        ->and($connection->provisioning['allowed_domains'])->toBe(['acme.com'])
        ->and($connection->provisioning['default_role'])->toBe('member')
        ->and($connection->config['allow_idp_initiated'])->toBeTrue()
        ->and($connection->config['idp_entity_id'])->toBe('https://idp.acme.test/entity')
        ->and($connection->metadata_url)->toBe('https://idp.acme.test/metadata');

    $this->get(route('gatekeep.admin.connections.edit', $connection))
        ->assertOk()
        ->assertInertia(fn (Assert $page) => $page
            ->component('Connections/Edit')
            ->where('connection.endpoints.acs_url', route('gatekeep.saml.acs', $connection))
            ->where('connection.endpoints.sp_metadata_url', route('gatekeep.saml.metadata', $connection))
            ->where('connection.values.attribute_map.preset', 'okta')
            ->where('connection.secret_set', false));
});

it('stores an oidc connection without revealing the client secret', function () {
    actAsAdmin();

    $this->post(route('gatekeep.admin.connections.store'), adminConnectionPayload([
        'name' => 'Okta OIDC',
        'protocol' => 'oidc',
        'domains' => ['acme.com'],
    ]))->assertRedirect();

    $connection = SsoConnection::query()->where('name', 'Okta OIDC')->first();

    expect($connection)->not->toBeNull()
        ->and($connection->protocol->value)->toBe('oidc')
        ->and($connection->config['client_id'])->toBe('gatekeep-client')
        ->and($connection->config['client_secret'])->toBe('gatekeep-secret')
        ->and($connection->config['scopes'])->toBe(['openid', 'email', 'profile'])
        ->and($connection->metadata_url)->toBeNull();

    expect(DB::table('sso_connections')->where('id', $connection->id)->value('config'))
        ->not->toContain('gatekeep-secret');

    $this->get(route('gatekeep.admin.connections.edit', $connection))
        ->assertOk()
        ->assertDontSee('gatekeep-secret')
        ->assertInertia(fn (Assert $page) => $page
            ->where('connection.secret_set', true)
            ->where('connection.values.oidc.client_secret', '')
            ->where('connection.endpoints.oidc_callback_url', route('gatekeep.oidc.callback', $connection)));
});

it('keeps the client secret when the edit form leaves it blank', function () {
    actAsAdmin();
    $connection = oidcConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->put(route('gatekeep.admin.connections.update', $connection), adminConnectionPayload([
        'name' => 'Renamed OIDC',
        'protocol' => 'oidc',
        'oidc' => [
            'client_secret' => '',
        ],
    ]))->assertRedirect(route('gatekeep.admin.connections.edit', $connection));

    expect($connection->fresh()->name)->toBe('Renamed OIDC')
        ->and($connection->fresh()->config['client_secret'])->toBe('gatekeep-secret');
});

it('replaces the client secret when a new one is submitted', function () {
    actAsAdmin();
    $connection = oidcConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->put(route('gatekeep.admin.connections.update', $connection), adminConnectionPayload([
        'protocol' => 'oidc',
        'oidc' => [
            'client_secret' => 'rotated-secret',
        ],
    ]))->assertRedirect();

    expect($connection->fresh()->config['client_secret'])->toBe('rotated-secret');

    $this->get(route('gatekeep.admin.connections.edit', $connection))
        ->assertDontSee('rotated-secret')
        ->assertDontSee('gatekeep-secret');
});

it('rejects an incomplete saml connection', function () {
    actAsAdmin();

    $this->from(route('gatekeep.admin.connections.create'))
        ->post(route('gatekeep.admin.connections.store'), adminConnectionPayload([
            'saml' => [
                'idp_entity_id' => '',
                'sso_url' => '',
                'x509_certs' => '',
                'metadata_url' => '',
            ],
        ]))
        ->assertRedirect(route('gatekeep.admin.connections.create'))
        ->assertSessionHasErrors('saml.idp_entity_id');

    expect(SsoConnection::query()->count())->toBe(0);
});

it('rejects a domain that another connection already owns', function () {
    actAsAdmin();
    samlConnection(['domains' => ['acme.com']]);

    $this->from(route('gatekeep.admin.connections.create'))
        ->post(route('gatekeep.admin.connections.store'), adminConnectionPayload())
        ->assertRedirect(route('gatekeep.admin.connections.create'))
        ->assertSessionHasErrors('domains');

    expect(SsoConnection::query()->count())->toBe(1);
});

it('does not update a connection owned by another tenant', function () {
    actAsAdmin();
    $globex = samlConnection(['tenant_key' => 'globex', 'domains' => ['globex.com'], 'name' => 'Globex']);

    $this->put(route('gatekeep.admin.connections.update', $globex), adminConnectionPayload([
        'name' => 'Taken',
    ]))->assertNotFound();

    expect($globex->fresh()->name)->toBe('Globex');
});
