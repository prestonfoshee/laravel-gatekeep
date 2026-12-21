<?php

declare(strict_types=1);

use Gatekeep\Contracts\HostResolver;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Oidc\OidcClient;
use Gatekeep\Tests\Support\StaticHostResolver;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;

it('imports uploaded saml metadata onto the tenant connection', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->withHeaders(['Accept' => 'application/json'])
        ->post(route('gatekeep.admin.api.connections.metadata', $connection), [
            'metadata' => UploadedFile::fake()->createWithContent('okta.xml', adminFixture('okta-metadata.xml')),
        ])
        ->assertOk()
        ->assertJsonPath('message', 'Metadata imported.')
        ->assertJsonPath('connection.values.saml.idp_entity_id', 'http://www.okta.com/exk1a2b3c4d5e6f7g8h9');

    expect($connection->fresh()->config['idp_entity_id'])->toBe('http://www.okta.com/exk1a2b3c4d5e6f7g8h9')
        ->and($connection->fresh()->config['x509_certs'])->not->toBeEmpty();
});

it('imports saml metadata from an https url onto an existing connection', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);
    app()->instance(HostResolver::class, new StaticHostResolver([
        'metadata.example.test' => ['1.1.1.1'],
    ]));
    Http::swap(new Factory);
    Http::fake([
        'https://metadata.example.test/saml' => Http::response(adminFixture('okta-metadata.xml')),
    ]);

    $this->postJson(route('gatekeep.admin.api.connections.metadata', $connection), [
        'metadata_url' => 'https://metadata.example.test/saml',
    ])
        ->assertOk()
        ->assertJsonPath('message', 'Metadata imported.')
        ->assertJsonPath('connection.values.saml.metadata_url', 'https://metadata.example.test/saml')
        ->assertJsonPath('connection.values.saml.idp_entity_id', 'http://www.okta.com/exk1a2b3c4d5e6f7g8h9');
});

it('does not persist a connection when remote metadata url fetch fails during create', function () {
    actAsAdmin();
    app()->instance(HostResolver::class, new StaticHostResolver([
        'metadata.example.test' => ['1.1.1.1'],
    ]));
    Http::swap(new Factory);
    Http::fake([
        'https://metadata.example.test/saml' => Http::response('not-xml', 500),
    ]);

    $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload([
        'saml' => [
            'idp_entity_id' => '',
            'sso_url' => '',
            'x509_certs' => '',
            'metadata_url' => 'https://metadata.example.test/saml',
        ],
    ]))
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['saml.metadata_url']);

    expect(SsoConnection::query()->count())->toBe(0);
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

    $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload([
        'saml' => [
            'idp_entity_id' => '',
            'sso_url' => '',
            'x509_certs' => '',
            'metadata_url' => 'https://metadata.example.test/saml',
        ],
    ]))->assertCreated()
        ->assertJsonPath('connection.values.saml.idp_entity_id', 'http://www.okta.com/exk1a2b3c4d5e6f7g8h9');

    $connection = SsoConnection::query()->where('name', 'Okta')->first();

    expect($connection)->not->toBeNull()
        ->and($connection->metadata_url)->toBe('https://metadata.example.test/saml')
        ->and($connection->metadata_refreshed_at)->not->toBeNull()
        ->and($connection->config['idp_entity_id'])->toBe('http://www.okta.com/exk1a2b3c4d5e6f7g8h9')
        ->and($connection->config['x509_certs'][0] ?? null)->not->toBe('pending');
});

it('rejects a private metadata url and leaves the connection unchanged', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);
    $entityId = $connection->config['idp_entity_id'];
    Http::swap(new Factory);
    Http::fake();

    $this->postJson(route('gatekeep.admin.api.connections.metadata', $connection), [
        'metadata_url' => 'https://10.1.2.3/metadata',
    ])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['metadata']);

    expect($connection->fresh()->config['idp_entity_id'])->toBe($entityId);
    Http::assertNothingSent();
});

it('rejects a private or non-https metadata url even when an xml file is uploaded in the same request', function (string $blockedUrl) {
    actAsAdmin();
    $connection = samlConnection([
        'tenant_key' => 'acme',
        'domains' => ['acme.com'],
        'metadata_url' => null,
    ]);
    $entityId = $connection->config['idp_entity_id'];
    Http::swap(new Factory);
    Http::fake();

    $this->withHeaders(['Accept' => 'application/json'])
        ->post(route('gatekeep.admin.api.connections.metadata', $connection), [
            'metadata' => UploadedFile::fake()->createWithContent('okta.xml', adminFixture('okta-metadata.xml')),
            'metadata_url' => $blockedUrl,
        ])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['metadata'])
        ->assertJsonPath('errors.metadata.0', 'The metadata URL is not allowed.');

    $fresh = $connection->fresh();

    expect($fresh->config['idp_entity_id'])->toBe($entityId)
        ->and($fresh->metadata_url)->toBeNull();
    Http::assertNothingSent();
})->with([
    'private ipv4' => ['https://10.1.2.3/metadata'],
    'non-https' => ['http://metadata.example.test/saml'],
]);

it('imports uploaded xml metadata together with an allowed https metadata url', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);
    app()->instance(HostResolver::class, new StaticHostResolver([
        'metadata.example.test' => ['1.1.1.1'],
    ]));
    Http::swap(new Factory);
    Http::fake();

    $this->withHeaders(['Accept' => 'application/json'])
        ->post(route('gatekeep.admin.api.connections.metadata', $connection), [
            'metadata' => UploadedFile::fake()->createWithContent('okta.xml', adminFixture('okta-metadata.xml')),
            'metadata_url' => 'https://metadata.example.test/saml',
        ])
        ->assertOk()
        ->assertJsonPath('connection.values.saml.metadata_url', 'https://metadata.example.test/saml')
        ->assertJsonPath('connection.values.saml.idp_entity_id', 'http://www.okta.com/exk1a2b3c4d5e6f7g8h9');

    $fresh = $connection->fresh();

    expect($fresh->metadata_url)->toBe('https://metadata.example.test/saml')
        ->and($fresh->config['idp_entity_id'])->toBe('http://www.okta.com/exk1a2b3c4d5e6f7g8h9');
    Http::assertNothingSent();
});

it('rejects an xxe metadata upload', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->withHeaders(['Accept' => 'application/json'])
        ->post(route('gatekeep.admin.api.connections.metadata', $connection), [
            'metadata' => UploadedFile::fake()->createWithContent('xxe.xml', adminFixture('xxe-metadata.xml')),
        ])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['metadata']);
});

it('rejects metadata import for an oidc connection', function () {
    actAsAdmin();
    $connection = oidcConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->postJson(route('gatekeep.admin.api.connections.metadata', $connection), [
        'metadata_url' => 'https://metadata.example.test/saml',
    ])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['metadata']);
});

it('rejects metadata import when neither file nor url is provided', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->postJson(route('gatekeep.admin.api.connections.metadata', $connection), [])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['metadata']);
});

it('reports that a saml connection with a readable certificate is ready', function () {
    actAsAdmin();
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->postJson(route('gatekeep.admin.api.connections.test', $connection))
        ->assertOk()
        ->assertExactJson([
            'ok' => true,
            'message' => 'The SAML connection is ready.',
        ]);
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

    $response = $this->postJson(route('gatekeep.admin.api.connections.test', $connection))
        ->assertOk()
        ->assertJsonPath('ok', false);

    expect((string) $response->json('message'))->not->toContain('not-a-certificate');
});

it('tests an oidc connection with fresh discovery bypassing cache and does not echo the provider body', function () {
    actAsAdmin();
    $connection = oidcConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.acme.test' => ['1.1.1.1'],
    ]));
    Http::swap(new Factory);
    Http::fake([
        'https://idp.acme.test/.well-known/openid-configuration' => Http::sequence()
            ->push(oidcDiscovery())
            ->push(oidcDiscovery()),
    ]);

    // Warm the discovery cache first.
    app(OidcClient::class)->discover('https://idp.acme.test');

    // Admin connection test must bypass cache (fresh: true) and make a second HTTP request.
    $this->postJson(route('gatekeep.admin.api.connections.test', $connection))
        ->assertOk()
        ->assertExactJson([
            'ok' => true,
            'message' => 'Discovery succeeded for https://idp.acme.test.',
        ]);

    Http::assertSentCount(2);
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

    $response = $this->postJson(route('gatekeep.admin.api.connections.test', $connection))
        ->assertOk()
        ->assertJsonPath('ok', false);

    expect((string) $response->json('message'))
        ->toBe('The OpenID provider could not be reached.')
        ->not->toContain('secret-body-marker');
});
