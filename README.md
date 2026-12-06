# Gatekeep

[![Tests](https://github.com/prestonfoshee/laravel-gatekeep/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/prestonfoshee/laravel-gatekeep/actions/workflows/tests.yml)
[![Coverage](https://github.com/prestonfoshee/laravel-gatekeep/actions/workflows/coverage.yml/badge.svg?branch=main)](https://github.com/prestonfoshee/laravel-gatekeep/actions/workflows/coverage.yml)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen)](https://github.com/prestonfoshee/laravel-gatekeep/actions/workflows/static.yml)
[![Version](https://img.shields.io/packagist/v/prestonfoshee/laravel-gatekeep.svg)](https://packagist.org/packages/prestonfoshee/laravel-gatekeep)

Self-hosted, open-source multi-tenant enterprise SSO (SAML 2.0 + OIDC) for Laravel. IdP-initiated SAML is supported and off by default, identity-provider metadata can be imported from an upload or an HTTPS URL, and service-provider certificates rotate without downtime. The first login can create a user, later logins update names, and attribute presets cover Okta, Entra, Google, and a generic map. OIDC uses the same discovery and provisioning flow. An optional stancl/tenancy resolver, a Blade SSO button, and a JavaScript-free discovery form are included. The admin UI is a separate package.

## Requirements

- PHP 8.2–8.4
- Laravel 12 or 13

Laravel 13 requires PHP 8.3. Pest 3 covers PHP 8.2 with Laravel 12. Laravel 13 is tested with Pest 4, because Pest 3's Laravel plugin does not support Laravel 13. Laravel 11 is not supported: it is end of life, and current Composer blocks every 11.x release.

## Installation

```bash
composer require prestonfoshee/laravel-gatekeep
```

`v1.0.0` is the first stable tag. Packagist serves it after that tag is published. The service provider is auto-discovered. Publish the config and migrations, then migrate:

```bash
php artisan vendor:publish --tag=gatekeep-config
php artisan vendor:publish --tag=gatekeep-migrations
php artisan migrate
```

To try the package from a local checkout before it is on Packagist:

```bash
composer config repositories.gatekeep path ../laravel-gatekeep
composer require prestonfoshee/laravel-gatekeep:@dev
```

## Tenancy and the login form

See [docs/tenancy.md](docs/tenancy.md). `StanclTenantResolver` is first in the default resolver list and returns the current stancl tenant only after tenancy is initialized, so central domains still discover a connection by email. `<x-gatekeep::discovery-form />` posts to `/sso/discover` without JavaScript. Add the `gatekeep.sso-required` middleware to a password login route to send an enforced domain to SSO.

`stancl/tenancy` is suggested, not required. It is a dev dependency here so the resolver can be tested.

## Admin UI

`packages/admin` is optional. It is an Inertia, React, and TypeScript UI for connections, metadata import, the attribute map, a connection test, and the login-attempt log. Inertia is a dependency of that package, not of the core package.

The UI is authorized with the `manageSso` gate. The tenant is the current stancl tenant, or the subdomain. An email address does not select the tenant. Apps that use neither stancl nor subdomains can name the tenant from the request:

```php
use Illuminate\Http\Request;

Gatekeep\Admin\GatekeepAdmin::resolveTenantUsing(function (Request $request): ?string {
    $key = $request->user()->tenant_key ?? null;

    return is_string($key) ? $key : null;
});
```

Define `manageSso` again from `AppServiceProvider::boot()` to replace the default, or narrow it:

```php
Gatekeep\Admin\GatekeepAdmin::authorizeUsing(
    fn ($user, string $tenantKey): bool => $user->canManageTenant($tenantKey) === true,
);
```

Prebuilt Vite assets ship in the package. Publish the config to change the prefix:

```bash
php artisan vendor:publish --tag=gatekeep-admin-config
```

For a local app, require both packages from this checkout:

```bash
composer config repositories.gatekeep path ../laravel-gatekeep
composer config repositories.gatekeep-admin path ../laravel-gatekeep/packages/admin
composer require prestonfoshee/laravel-gatekeep:@dev prestonfoshee/laravel-gatekeep-admin:*
```

## Demo

`demo/` is a Breeze React app with two seeded tenants. `acme.test` signs in with Keycloak SAML and `globex.test` signs in with Keycloak OIDC. `docker compose up --build` starts the app, Postgres, and Keycloak, which imports `demo/keycloak/realm.json`. See [demo/README.md](demo/README.md). Okta and Entra setup for a free tenant is in [demo/docs/okta.md](demo/docs/okta.md) and [demo/docs/entra.md](demo/docs/entra.md).

The core package does not require Inertia, React, or Vite. The demo requires this package and `packages/admin` as path repositories.

## Documentation

Guides for install, a quick start, Okta, Entra, Keycloak, custom resolvers and drivers, the security model, and upgrades live in [`docs/guide`](docs/guide/install.md). The [security checklist](docs/security-checklist.md) maps each Section 8 control to the test that covers it. The VitePress site deploys to GitHub Pages from `main` at `https://prestonfoshee.github.io/laravel-gatekeep/`.

## Testing

```bash
composer test
composer analyse
composer format -- --test
composer test:coverage
composer test:mutate
```

`composer test:coverage` fails under 90 percent line coverage. `composer test:mutate` mutates `ConnectionConfigValidator` and `IdTokenValidator` and fails under 65 percent. Both need PCOV or Xdebug. The test matrix does not collect coverage. The coverage and mutation workflows do.

## License

MIT. See [LICENSE](LICENSE).
