<?php

declare(strict_types=1);

use Gatekeep\Contracts\HostResolver;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Tests\Support\StaticHostResolver;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;

it('imports uploaded saml metadata onto the tenant connection', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->post(route('gatekeep.admin.connections.metadata', $connection), [
        'metadata' => UploadedFile::fake()->createWithContent('okta.xml', adminFixture('okta-metadata.xml')),
    ])->assertRedirect(route('gatekeep.admin.connections.edit', $connection));

    expect($connection->fresh()->config['idp_entity_id'])->toBe('http://www.okta.com/exk1a2b3c4d5e6f7g8h9')
        ->and($connection->fresh()->config['x509_certs'])->not->toBeEmpty();
});

it('imports a metadata url when a new saml connection has no certificate yet', function () {
    actAsAdmin();
    app()->instance(HostResolver::class, new StaticHostResolver([
        'metadata.example.test' => ['1.1.1.1'],
    ]));
    Http::swap(new Factory);
    Http::fake([
        'https://metadata.example.test/saml' => Http::response(adminFixture('okta-metadata.xml')),
    ]);

    $this->post(route('gatekeep.admin.connections.store'), adminConnectionPayload([
        'saml' => [
            'idp_entity_id' => '',
            'sso_url' => '',
            'x509_certs' => '',
            'metadata_url' => 'https://metadata.example.test/saml',
        ],
    ]))->assertRedirect();

    $connection = SsoConnection::query()->where('name', 'Okta')->first();

    expect($connection)->not->toBeNull()
        ->and($connection->metadata_url)->toBe('https://metadata.example.test/saml')
        ->and($connection->config['idp_entity_id'])->toBe('http://www.okta.com/exk1a2b3c4d5e6f7g8h9')
        ->and($connection->config['x509_certs'][0] ?? null)->not->toBe('pending');
});

it('rejects a private metadata url and leaves the connection unchanged', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);
    $entityId = $connection->config['idp_entity_id'];
    Http::swap(new Factory);
    Http::fake();

    $this->from(route('gatekeep.admin.connections.edit', $connection))
        ->post(route('gatekeep.admin.connections.metadata', $connection), [
            'metadata_url' => 'https://10.1.2.3/metadata',
        ])
        ->assertRedirect(route('gatekeep.admin.connections.edit', $connection))
        ->assertSessionHasErrors('metadata');

    expect($connection->fresh()->config['idp_entity_id'])->toBe($entityId);
    Http::assertNothingSent();
});

it('rejects an xxe metadata upload', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->from(route('gatekeep.admin.connections.edit', $connection))
        ->post(route('gatekeep.admin.connections.metadata', $connection), [
            'metadata' => UploadedFile::fake()->createWithContent('xxe.xml', adminFixture('xxe-metadata.xml')),
        ])
        ->assertRedirect(route('gatekeep.admin.connections.edit', $connection))
        ->assertSessionHasErrors('metadata');
});

it('rejects metadata import for an oidc connection', function () {
    actAsAdmin();
    $connection = oidcConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->from(route('gatekeep.admin.connections.edit', $connection))
        ->post(route('gatekeep.admin.connections.metadata', $connection), [
            'metadata_url' => 'https://metadata.example.test/saml',
        ])
        ->assertRedirect(route('gatekeep.admin.connections.edit', $connection))
        ->assertSessionHasErrors('metadata');
});

it('reports that a saml connection with a readable certificate is ready', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->post(route('gatekeep.admin.connections.test', $connection))
        ->assertRedirect(route('gatekeep.admin.connections.edit', $connection))
        ->assertSessionHas('connection_test', [
            'ok' => true,
            'message' => 'The SAML connection is ready.',
        ]);

    $this->get(route('gatekeep.admin.connections.edit', $connection))
        ->assertInertia(fn (Assert $page) => $page
            ->where('flash.test.ok', true)
            ->where('flash.test.message', 'The SAML connection is ready.'));
});

it('reports an unreadable saml certificate without echoing it', function () {
    actAsAdmin();
    $connection = samlConnection([
        'tenant_key' => 'acme',
        'domains' => ['acme.com'],
        'config' => [
            'idp_entity_id' => 'https://idp.acme.test/entity',
            'sso_url' => 'https://idp.acme.test/sso',
            'x509_certs' => ['not-a-certificate'],
        ],
    ]);

    $this->post(route('gatekeep.admin.connections.test', $connection))
        ->assertSessionHas('connection_test.ok', false);

    expect(session('connection_test.message'))->not->toContain('not-a-certificate');
});

it('tests an oidc connection with discovery and does not echo the provider body', function () {
    actAsAdmin();
    $connection = oidcConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.acme.test' => ['1.1.1.1'],
    ]));
    Http::swap(new Factory);
    Http::fake([
        'https://idp.acme.test/.well-known/openid-configuration' => Http::response(oidcDiscovery()),
    ]);

    $this->post(route('gatekeep.admin.connections.test', $connection))
        ->assertSessionHas('connection_test', [
            'ok' => true,
            'message' => 'Discovery succeeded for https://idp.acme.test.',
        ]);
});

it('hides the provider body when oidc discovery fails', function () {
    actAsAdmin();
    $connection = oidcConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.acme.test' => ['1.1.1.1'],
    ]));
    Http::swap(new Factory);
    Http::fake([
        'https://idp.acme.test/.well-known/openid-configuration' => Http::response('secret-body-marker', 500),
    ]);

    $this->post(route('gatekeep.admin.connections.test', $connection))
        ->assertSessionHas('connection_test.ok', false);

    expect(session('connection_test.message'))
        ->toBe('The OpenID provider could not be reached.')
        ->not->toContain('secret-body-marker');
});
