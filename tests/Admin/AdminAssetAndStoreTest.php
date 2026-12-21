<?php

declare(strict_types=1);

use Gatekeep\Admin\Support\AdminAssets;
use Gatekeep\Admin\Support\ConnectionTester;
use Gatekeep\Contracts\HostResolver;
use Gatekeep\Events\IdpCertificateChanged;
use Gatekeep\Events\IdpMetadataRefreshed;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Tests\AdminTestCase;
use Gatekeep\Tests\Support\SamlResponseFactory;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;

it('fails closed on the default manageSso gate when no authorizeAdminUsing hook is registered', function () {
    actAsAdmin(authorize: false);

    $this->get(route('gatekeep.admin.spa'))->assertForbidden();
    $this->getJson(route('gatekeep.admin.api.connections.index'))->assertForbidden();
});

it('never overwrites an app-defined manageSso gate', function () {
    AdminTestCase::$beforeBooted = static function (): void {
        Gate::define('manageSso', fn (mixed $user, mixed $tenant): bool => $tenant === 'acme');
    };

    $this->refreshApplication();
    $this->defineDatabaseMigrations();
    asTenant('acme.test');

    actAsAdmin(authorize: false);

    $this->getJson(route('gatekeep.admin.api.connections.index'))
        ->assertOk()
        ->assertJsonPath('tenant', 'acme');

    asTenant('globex.test');

    $this->getJson(route('gatekeep.admin.api.connections.index'))
        ->assertForbidden();
});

it('rejects path traversal, null bytes, backslashes, and symlink escapes in AdminAssets', function () {
    $temp = sys_get_temp_dir().'/gatekeep-assets-'.bin2hex(random_bytes(8));
    $dist = $temp.'/dist';
    $outside = $temp.'/secret.txt';

    mkdir($dist.'/assets', 0755, true);
    file_put_contents($outside, 'TOP-SECRET');
    file_put_contents($dist.'/assets/app.js', 'console.log("ok");');
    symlink($outside, $dist.'/assets/escape.js');

    try {
        $assets = new AdminAssets($dist);

        expect($assets->file('assets/app.js'))->toBe(realpath($dist.'/assets/app.js'))
            ->and($assets->file(''))->toBeNull()
            ->and($assets->file('../secret.txt'))->toBeNull()
            ->and($assets->file('assets/../../secret.txt'))->toBeNull()
            ->and($assets->file("assets/app.js\0.css"))->toBeNull()
            ->and($assets->file('assets\\app.js'))->toBeNull()
            ->and($assets->file('/assets/app.js'))->toBeNull()
            ->and($assets->file('assets/./app.js'))->toBeNull()
            ->and($assets->file('assets//app.js'))->toBeNull()
            ->and($assets->file('assets/escape.js'))->toBeNull()
            ->and($assets->file('assets'))->toBeNull()
            ->and($assets->file('assets/missing.js'))->toBeNull()
            ->and($assets->entry())->toBe(['script' => null, 'styles' => []]);

        expect($assets->contentType('a.css'))->toBe('text/css; charset=UTF-8')
            ->and($assets->contentType('a.js'))->toBe('text/javascript; charset=UTF-8')
            ->and($assets->contentType('a.json'))->toBe('application/json')
            ->and($assets->contentType('a.map'))->toBe('application/json')
            ->and($assets->contentType('a.svg'))->toBe('image/svg+xml')
            ->and($assets->contentType('a.woff'))->toBe('font/woff')
            ->and($assets->contentType('a.woff2'))->toBe('font/woff2')
            ->and($assets->contentType('a.bin'))->toBe('application/octet-stream');
    } finally {
        @unlink($dist.'/assets/escape.js');
        @unlink($dist.'/assets/app.js');
        @rmdir($dist.'/assets');
        @rmdir($dist);
        @unlink($outside);
        @rmdir($temp);
    }
});

it('returns 404 from AssetController for traversal and missing assets', function () {
    actAsAdmin();

    $this->get('http://acme.test/sso/admin/assets/missing.js')->assertNotFound();
    $this->get('http://acme.test/sso/admin/assets/..%2F..%2Fcomposer.json')->assertNotFound();
});

it('fetches remote metadata before opening a database transaction and never writes pending placeholders', function () {
    actAsAdmin();
    Event::fake([IdpCertificateChanged::class, IdpMetadataRefreshed::class]);

    $lookups = 0;
    app()->instance(HostResolver::class, new class($lookups) implements HostResolver
    {
        public function __construct(private int &$lookups) {}

        public function addresses(string $host): array
        {
            $this->lookups++;

            return $host === 'metadata.example.test' ? ['1.1.1.1'] : [];
        }
    });

    $transactionLevelBefore = DB::transactionLevel();
    $transactionLevelDuringHttp = null;

    Http::swap(new Factory);
    Http::fake(function () use (&$transactionLevelDuringHttp) {
        $transactionLevelDuringHttp = DB::transactionLevel();

        return Http::response(adminFixture('okta-metadata.xml'));
    });

    $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload([
        'saml' => [
            'idp_entity_id' => '',
            'sso_url' => '',
            'x509_certs' => '',
            'metadata_url' => 'https://metadata.example.test/saml',
        ],
    ]))->assertCreated();

    expect($transactionLevelDuringHttp)->toBe($transactionLevelBefore)
        ->and($lookups)->toBe(1);
    Event::assertDispatched(IdpCertificateChanged::class);
    Event::assertDispatched(IdpMetadataRefreshed::class);
});

it('rejects private metadata urls before saving even when manual saml fields are provided', function () {
    actAsAdmin();
    Http::swap(new Factory);
    Http::fake();

    $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload([
        'saml' => [
            'metadata_url' => 'https://127.0.0.1/metadata',
        ],
    ]))
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['saml.metadata_url']);

    expect(SsoConnection::query()->count())->toBe(0);
    Http::assertNothingSent();
});

it('switches a connection cleanly from saml to oidc and clears metadata fields', function () {
    actAsAdmin();
    $connection = samlConnection([
        'tenant_key' => 'acme',
        'domains' => ['acme.com'],
        'metadata_url' => 'https://idp.acme.test/metadata',
        'metadata_refreshed_at' => now(),
    ]);

    $this->putJson(route('gatekeep.admin.api.connections.update', $connection), adminConnectionPayload([
        'name' => 'Switched OIDC',
        'protocol' => 'oidc',
        'oidc' => [
            'issuer' => 'https://idp.acme.test',
            'client_id' => 'switched-client',
            'client_secret' => 'switched-secret',
            'redirect_uri' => 'https://acme.test/sso/oidc/callback',
            'scopes' => 'openid email',
        ],
    ]))
        ->assertOk()
        ->assertJsonPath('connection.values.protocol', 'oidc')
        ->assertJsonPath('connection.secret_set', true);

    $fresh = $connection->fresh();

    expect($fresh->protocol->value)->toBe('oidc')
        ->and($fresh->metadata_url)->toBeNull()
        ->and($fresh->metadata_refreshed_at)->toBeNull()
        ->and($fresh->config)->toHaveKey('client_id', 'switched-client')
        ->and($fresh->config)->not->toHaveKey('idp_entity_id')
        ->and($fresh->config)->not->toHaveKey('x509_certs');

    // Switch back from OIDC to SAML and ensure client_secret is removed.
    $this->putJson(route('gatekeep.admin.api.connections.update', $fresh), adminConnectionPayload([
        'name' => 'Switched SAML',
        'protocol' => 'saml',
        'saml' => [
            'idp_entity_id' => 'https://idp.acme.test/entity',
            'sso_url' => 'https://idp.acme.test/sso',
            'x509_certs' => SamlResponseFactory::certificate()."\n".SamlResponseFactory::certificate(),
            'sp_entity_id' => 'https://acme.test/sp',
            'metadata_url' => '',
        ],
    ]))
        ->assertOk()
        ->assertJsonPath('connection.values.protocol', 'saml')
        ->assertJsonPath('connection.secret_set', false);

    $reverted = $fresh->fresh();

    expect($reverted->protocol->value)->toBe('saml')
        ->and($reverted->config)->not->toHaveKey('client_secret')
        ->and($reverted->config['sp_entity_id'] ?? null)->toBe('https://acme.test/sp')
        ->and($reverted->config['x509_certs'])->toHaveCount(2);
});

it('prevents deleting another tenant connection', function () {
    actAsAdmin();
    $globex = samlConnection(['tenant_key' => 'globex', 'domains' => ['globex.com'], 'name' => 'Globex']);

    $this->deleteJson(route('gatekeep.admin.api.connections.destroy', $globex))
        ->assertNotFound();

    expect(SsoConnection::query()->whereKey($globex->id)->exists())->toBeTrue();
});

it('enforces the configured metadata upload size cap in MetadataImportController', function () {
    actAsAdmin();
    config()->set('gatekeep.metadata.max_bytes', 64);
    $connection = samlConnection(['tenant_key' => 'acme', 'domains' => ['acme.com']]);

    $this->withHeaders(['Accept' => 'application/json'])
        ->post(route('gatekeep.admin.api.connections.metadata', $connection), [
            'metadata' => UploadedFile::fake()->createWithContent('large.xml', str_repeat('a', 128)),
        ])
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['metadata'])
        ->assertJsonPath('errors.metadata.0', 'The identity provider metadata is too large.');
});

it('validates invalid domains and allowed_domains cleanly on store', function () {
    actAsAdmin();

    $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload([
        'domains' => ['not a domain!'],
    ]))
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['domains']);

    $this->postJson(route('gatekeep.admin.api.connections.store'), adminConnectionPayload([
        'provisioning' => [
            'allowed_domains' => 'alice@acme.com',
        ],
    ]))
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['provisioning.allowed_domains']);
});

it('reports incomplete configuration safely from ConnectionTester', function () {
    $tester = app(ConnectionTester::class);

    $incompleteOidc = oidcConnection([
        'config' => [
            'issuer' => '',
            'client_id' => 'client',
            'client_secret' => 'secret',
        ],
    ]);

    expect($tester->test($incompleteOidc))->toBe([
        'ok' => false,
        'message' => 'The connection configuration is incomplete.',
    ]);

    $incompleteSaml = samlConnection([
        'domains' => ['incomplete.test'],
        'config' => [
            'idp_entity_id' => 'https://idp.incomplete.test',
            'sso_url' => 'http://insecure.invalid/sso',
            'x509_certs' => [],
        ],
    ]);

    expect($tester->test($incompleteSaml))->toBe([
        'ok' => false,
        'message' => 'The connection configuration is incomplete.',
    ]);
});
