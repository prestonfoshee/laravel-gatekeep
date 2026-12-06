<?php

declare(strict_types=1);

use Gatekeep\Admin\GatekeepAdmin;
use Gatekeep\Admin\Support\AdminAssets;
use Gatekeep\Tests\AdminTestCase;
use Inertia\Testing\AssertableInertia as Assert;

it('sends guests to the login route', function () {
    $this->get(route('gatekeep.admin.connections.index'))
        ->assertRedirect(route('login'));
});

it('lists only the resolved tenant connections', function () {
    actAsAdmin();
    samlConnection(['name' => 'Acme Okta', 'tenant_key' => 'acme', 'domains' => ['acme.com']]);
    samlConnection(['name' => 'Globex Okta', 'tenant_key' => 'globex', 'domains' => ['globex.com']]);

    $this->get(route('gatekeep.admin.connections.index'))
        ->assertOk()
        ->assertInertia(fn (Assert $page) => $page
            ->component('Connections/Index')
            ->where('tenant', 'acme')
            ->has('connections', 1)
            ->where('connections.0.name', 'Acme Okta'));
});

it('does not change tenant from an email query', function () {
    actAsAdmin();
    samlConnection(['name' => 'Acme Okta', 'tenant_key' => 'acme', 'domains' => ['acme.com']]);
    samlConnection(['name' => 'Globex Okta', 'tenant_key' => 'globex', 'domains' => ['globex.com']]);

    $this->get(route('gatekeep.admin.connections.index', ['email' => 'eve@globex.com']))
        ->assertOk()
        ->assertInertia(fn (Assert $page) => $page
            ->where('tenant', 'acme')
            ->has('connections', 1)
            ->where('connections.0.name', 'Acme Okta'));
});

it('hides another tenant connection', function () {
    actAsAdmin();
    $globex = samlConnection(['tenant_key' => 'globex', 'domains' => ['globex.com']]);

    $this->get(route('gatekeep.admin.connections.edit', $globex))->assertNotFound();
});

it('forbids the admin when no tenant can be resolved', function () {
    actAsAdmin();
    asTenant('localhost');

    $this->get(route('gatekeep.admin.connections.index'))->assertForbidden();
});

it('forbids a user the manageSso gate rejects', function () {
    actAsAdmin();
    GatekeepAdmin::authorizeUsing(fn (): bool => false);

    $this->get(route('gatekeep.admin.connections.index'))->assertForbidden();
});

it('passes the resolved tenant to the manageSso gate', function () {
    actAsAdmin();
    GatekeepAdmin::authorizeUsing(fn (mixed $user, string $tenant): bool => $tenant === 'acme');
    asTenant('globex.test');

    $this->get(route('gatekeep.admin.connections.index'))->assertForbidden();
});

it('uses a custom tenant resolver when subdomain and stancl do not match', function () {
    actAsAdmin();
    samlConnection(['name' => 'Globex Okta', 'tenant_key' => 'globex', 'domains' => ['globex.com']]);
    GatekeepAdmin::resolveTenantUsing(fn (): string => 'globex');
    asTenant('localhost');

    $this->get(route('gatekeep.admin.connections.index'))
        ->assertOk()
        ->assertInertia(fn (Assert $page) => $page
            ->where('tenant', 'globex')
            ->where('connections.0.name', 'Globex Okta'));
});

it('does not register admin routes when registration is disabled', function () {
    AdminTestCase::$registerAdminRoutes = false;
    $this->refreshApplication();

    $this->get('http://acme.test/sso/admin')->assertNotFound();
});

it('keeps inertia and tenancy out of the core package require', function () {
    $composer = json_decode((string) file_get_contents(dirname(__DIR__, 3).'/composer.json'), true);

    expect($composer)->toBeArray()
        ->and(array_keys($composer['require']))->not->toContain('inertiajs/inertia-laravel')
        ->and(array_keys($composer['require']))->not->toContain('stancl/tenancy')
        ->and($composer['require']['web-token/jwt-library'])->toBe('^4.3');
});

it('serves the prebuilt admin script', function () {
    actAsAdmin();
    $entry = app(AdminAssets::class)->entry();

    expect($entry['script'])->toBeString()->not->toBe('');

    $this->get($entry['script'])
        ->assertOk()
        ->assertHeader('content-type', 'text/javascript; charset=UTF-8');
});
