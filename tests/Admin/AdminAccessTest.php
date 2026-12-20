<?php

declare(strict_types=1);

use Gatekeep\Admin\Support\AdminAssets;
use Gatekeep\Facades\Gatekeep;
use Gatekeep\Tests\AdminTestCase;
use Illuminate\Support\Facades\Gate;

it('sends guests to the login route on the spa shell and returns 401 on the json api', function () {
    $this->get(route('gatekeep.admin.spa'))
        ->assertRedirect(route('login'));

    $this->getJson(route('gatekeep.admin.api.connections.index'))
        ->assertUnauthorized();
});

it('renders the spa shell for admin routes and does not swallow unknown api routes', function () {
    actAsAdmin();

    $this->get(route('gatekeep.admin.spa'))
        ->assertOk()
        ->assertSee('id="gatekeep-admin-root"', false)
        ->assertSee('name="csrf-token"', false)
        ->assertSee('&quot;tenant&quot;:&quot;acme&quot;', false);

    $this->get(route('gatekeep.admin.spa', ['path' => 'connections/create']))
        ->assertOk()
        ->assertSee('id="gatekeep-admin-root"', false);

    $this->getJson('http://acme.test/sso/admin/api/nonexistent')
        ->assertNotFound();
});

it('lists only the resolved tenant connections', function () {
    actAsAdmin();
    samlConnection(['name' => 'Acme Okta', 'tenant_key' => 'acme', 'domains' => ['acme.com']]);
    samlConnection(['name' => 'Globex Okta', 'tenant_key' => 'globex', 'domains' => ['globex.com']]);

    $this->getJson(route('gatekeep.admin.api.connections.index'))
        ->assertOk()
        ->assertJsonPath('tenant', 'acme')
        ->assertJsonCount(1, 'connections')
        ->assertJsonPath('connections.0.name', 'Acme Okta');
});

it('does not change tenant from an email query', function () {
    actAsAdmin();
    samlConnection(['name' => 'Acme Okta', 'tenant_key' => 'acme', 'domains' => ['acme.com']]);
    samlConnection(['name' => 'Globex Okta', 'tenant_key' => 'globex', 'domains' => ['globex.com']]);

    $this->getJson(route('gatekeep.admin.api.connections.index', ['email' => 'eve@globex.com']))
        ->assertOk()
        ->assertJsonPath('tenant', 'acme')
        ->assertJsonCount(1, 'connections')
        ->assertJsonPath('connections.0.name', 'Acme Okta');
});

it('hides another tenant connection', function () {
    actAsAdmin();
    $globex = samlConnection(['tenant_key' => 'globex', 'domains' => ['globex.com']]);

    $this->getJson(route('gatekeep.admin.api.connections.show', $globex))->assertNotFound();
});

it('forbids the admin when no tenant can be resolved', function () {
    actAsAdmin();
    asTenant('localhost');

    $this->getJson(route('gatekeep.admin.api.connections.index'))->assertForbidden();
});

it('forbids a user the manageSso gate rejects', function () {
    actAsAdmin(authorize: false);
    Gatekeep::authorizeAdminUsing(fn (): bool => false);

    $this->getJson(route('gatekeep.admin.api.connections.index'))->assertForbidden();
});

it('passes the resolved tenant to the manageSso gate', function () {
    actAsAdmin(authorize: false);
    Gatekeep::authorizeAdminUsing(fn (mixed $user, string $tenant): bool => $tenant === 'acme');
    asTenant('globex.test');

    $this->getJson(route('gatekeep.admin.api.connections.index'))->assertForbidden();
});

it('uses a custom tenant resolver for string, integer, and stringable tenant keys', function () {
    actAsAdmin();
    samlConnection(['name' => 'Globex Okta', 'tenant_key' => 'globex', 'domains' => ['globex.com']]);
    samlConnection(['name' => 'Tenant 42', 'tenant_key' => '42', 'domains' => ['forty-two.com']]);
    asTenant('localhost');

    Gatekeep::resolveAdminTenantUsing(fn (): string => 'globex');
    $this->getJson(route('gatekeep.admin.api.connections.index'))
        ->assertOk()
        ->assertJsonPath('tenant', 'globex')
        ->assertJsonPath('connections.0.name', 'Globex Okta');

    Gatekeep::resolveAdminTenantUsing(fn (): int => 42);
    $this->getJson(route('gatekeep.admin.api.connections.index'))
        ->assertOk()
        ->assertJsonPath('tenant', '42')
        ->assertJsonPath('connections.0.name', 'Tenant 42');

    Gatekeep::resolveAdminTenantUsing(fn (): Stringable => new class implements Stringable
    {
        public function __toString(): string
        {
            return '  globex  ';
        }
    });
    $this->getJson(route('gatekeep.admin.api.connections.index'))
        ->assertOk()
        ->assertJsonPath('tenant', 'globex')
        ->assertJsonPath('connections.0.name', 'Globex Okta');
});

it('does not register admin routes or gate when admin is disabled', function () {
    AdminTestCase::$adminEnabled = false;
    $this->refreshApplication();

    expect(Gate::has('manageSso'))->toBeFalse();
    $this->get('http://acme.test/sso/admin')->assertNotFound();
    $this->getJson('http://acme.test/sso/admin/api/connections')->assertNotFound();
});

it('keeps inertia and tenancy out of the core package require', function () {
    $composer = json_decode((string) file_get_contents(dirname(__DIR__, 2).'/composer.json'), true);

    expect($composer)->toBeArray()
        ->and(array_keys($composer['require']))->not->toContain('inertiajs/inertia-laravel')
        ->and(array_keys($composer['require']))->not->toContain('stancl/tenancy')
        ->and($composer['require']['web-token/jwt-library'])->toBe('^4.3');
});

it('serves the prebuilt admin script and stylesheet', function () {
    actAsAdmin();
    $entry = app(AdminAssets::class)->entry();

    expect($entry['script'])->toBeString()->not->toBe('')
        ->and($entry['styles'])->not->toBeEmpty();

    $this->get($entry['script'])
        ->assertOk()
        ->assertHeader('content-type', 'text/javascript; charset=UTF-8')
        ->assertHeader('x-content-type-options', 'nosniff');

    $this->get($entry['styles'][0])
        ->assertOk()
        ->assertHeader('content-type', 'text/css; charset=UTF-8')
        ->assertHeader('x-content-type-options', 'nosniff');
});

it('builds non-protocol-relative apiBase when admin route_prefix is empty or root', function (string $prefix) {
    actAsAdmin();
    config(['gatekeep.admin.route_prefix' => $prefix]);

    $this->get(route('gatekeep.admin.spa'))
        ->assertOk()
        ->assertViewHas('config', [
            'tenant' => 'acme',
            'basePath' => '/',
            'apiBase' => '/api',
        ]);
})->with(['empty' => '', 'slash' => '/']);
