# Gatekeep

Self-hosted, open-source multi-tenant enterprise SSO (SAML 2.0 + OIDC) for Laravel. IdP-initiated SAML is supported and off by default, identity-provider metadata can be imported from an upload or an HTTPS URL, and service-provider certificates rotate without downtime. The first login can create a user, later logins update names, and attribute presets cover Okta, Entra, Google, and a generic map. OIDC uses the same discovery and provisioning flow. An optional stancl/tenancy resolver, a Blade SSO button, and a JavaScript-free discovery form are included. The admin UI is a separate package.

## Requirements

- PHP 8.2–8.4
- Laravel 12 or 13

Laravel 13 requires PHP 8.3. Pest 3 covers PHP 8.2 with Laravel 12. Laravel 13 is tested with Pest 4, because Pest 3's Laravel plugin does not support Laravel 13. Laravel 11 is not supported: it is end of life, and current Composer blocks every 11.x release.

## Installation

```bash
composer require prestonfoshee/laravel-gatekeep
```

The service provider is auto-discovered. Publish the config and migrations, then migrate:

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

## Testing

```bash
composer test
composer analyse
composer format
```

## License

MIT. See [LICENSE](LICENSE).
