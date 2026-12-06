<?php

declare(strict_types=1);

use Gatekeep\Contracts\TenantResolver;
use Gatekeep\Integrations\Stancl\StanclTenantResolver;
use Illuminate\Http\Request;
use Stancl\Tenancy\Contracts\Tenant;
use Stancl\Tenancy\Tenancy;
use Stancl\Tenancy\TenancyServiceProvider;

beforeEach(function () {
    $this->app->register(TenancyServiceProvider::class);
});

it('resolves the current stancl tenant when tenancy is initialized', function () {
    ssoConnection();
    initializeTenancy('globex');

    $tenantKey = app(TenantResolver::class)->resolve(Request::create('http://globex.app.test/sso/discover', 'POST', [
        'email' => 'alice@acme.com',
    ]), 'alice@acme.com');

    expect($tenantKey)->toBe('globex');
});

it('keeps the email domain on central requests where tenancy is not initialized', function () {
    ssoConnection();

    $tenantKey = app(TenantResolver::class)->resolve(Request::create('http://localhost/sso/discover', 'POST', [
        'email' => 'alice@acme.com',
    ]), 'alice@acme.com');

    expect(app(Tenancy::class)->initialized)->toBeFalse()
        ->and($tenantKey)->toBe('acme');
});

it('returns null when stancl tenancy is not installed', function () {
    $resolver = new StanclTenantResolver('Missing\\Tenancy\\Tenancy');

    expect($resolver->resolve(Request::create('http://globex.app.test/login'), 'alice@acme.com'))->toBeNull();
});

it('casts an integer tenant key to a string', function () {
    initializeTenancy(15);

    expect(app(StanclTenantResolver::class)->resolve(Request::create('/')))->toBe('15');
});

it('ignores an empty tenant key so later resolvers can run', function () {
    ssoConnection();
    initializeTenancy('   ');

    expect(app(StanclTenantResolver::class)->resolve(Request::create('/')))->toBeNull()
        ->and(app(TenantResolver::class)->resolve(Request::create('/sso/discover', 'POST'), 'alice@acme.com'))->toBe('acme');
});

it('returns null when tenancy is initialized without a tenant', function () {
    $tenancy = app(Tenancy::class);
    $tenancy->initialized = true;
    $tenancy->tenant = null;

    expect(app(StanclTenantResolver::class)->resolve(Request::create('/')))->toBeNull();
});

it('returns null when the tenant key is not a string or integer', function () {
    app(Tenancy::class)->initialize(new class implements Tenant
    {
        public function getTenantKeyName(): string
        {
            return 'id';
        }

        public function getTenantKey(): mixed
        {
            return ['not-a-key'];
        }

        public function getInternal(string $key): mixed
        {
            return null;
        }

        public function setInternal(string $key, mixed $value): void {}

        public function run(callable $callback): mixed
        {
            return $callback($this);
        }
    });

    expect(app(StanclTenantResolver::class)->resolve(Request::create('/')))->toBeNull();
});

it('ends tenancy and falls back to the email domain', function () {
    ssoConnection();
    initializeTenancy('globex');

    expect(app(TenantResolver::class)->resolve(Request::create('/'), 'alice@acme.com'))->toBe('globex');

    app(Tenancy::class)->end();

    expect(app(TenantResolver::class)->resolve(Request::create('/'), 'alice@acme.com'))->toBe('acme');
});

function initializeTenancy(int|string $key): void
{
    app(Tenancy::class)->initialize(new class($key) implements Tenant
    {
        public function __construct(private readonly int|string $key) {}

        public function getTenantKeyName(): string
        {
            return 'id';
        }

        public function getTenantKey(): int|string
        {
            return $this->key;
        }

        public function getInternal(string $key): mixed
        {
            return null;
        }

        public function setInternal(string $key, mixed $value): void {}

        public function run(callable $callback): mixed
        {
            return $callback($this);
        }
    });
}
