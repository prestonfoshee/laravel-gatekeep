# Tenancy and the login form

stancl/tenancy is optional. The package suggests it and installs it as a dev dependency so the resolver can be tested. Applications that do not use stancl never load it: `StanclTenantResolver` checks `class_exists` and returns null when the tenancy class is missing.

The default resolver list is `StanclTenantResolver`, then `EmailDomainResolver`, then `SubdomainResolver`. The stancl resolver returns a tenant key only when tenancy is initialized. Otherwise it returns null and the next resolver runs. Remove `StanclTenantResolver` from the published `gatekeep.resolvers` list to keep email and subdomain resolution even on tenant domains.

The tenant key is `tenant()->getTenantKey()`. It has to match `sso_connections.tenant_key`. An integer key is cast to a string. An empty key is ignored.

## Central routes

Central domains are the hosts in stancl's `tenancy.central_domains` (by default `127.0.0.1` and `localhost`, plus the marketing host). Requests on those hosts do not initialize tenancy. `PreventAccessFromCentralDomains` keeps tenant routes off them.

With `gatekeep.register_routes` left at `true`, Gatekeep registers its routes for the whole application during boot. On a central host the stancl resolver returns null, so `/sso/discover` uses the email domain and then the subdomain. Put `<x-gatekeep::discovery-form />` on the central login page for that flow.

`Gatekeep::routes()` loads `routes/gatekeep.php` once. A second call does not register the routes again. Automatic registration is outside any tenant middleware group, so a later call inside `routes/tenant.php` does not move those routes.

## Tenant routes

`routes/tenant.php` is the group wrapped in `InitializeTenancyByDomain` and `PreventAccessFromCentralDomains`. Tenancy is initialized before the controller runs, so the resolver returns the current tenant and does not fall through to the email domain.

Set `gatekeep.register_routes` to `false` and call `Gatekeep::routes()` inside that group when SSO should run only after the tenant is initialized:

```php
use Gatekeep\Facades\Gatekeep;
use Stancl\Tenancy\Middleware\InitializeTenancyByDomain;
use Stancl\Tenancy\Middleware\PreventAccessFromCentralDomains;

Route::middleware([
    'web',
    InitializeTenancyByDomain::class,
    PreventAccessFromCentralDomains::class,
])->group(function () {
    Gatekeep::routes();
});
```

The outer middleware is applied to the SSO routes. On a central domain this group does not run, so discovery stays on the central copy of the routes when `register_routes` is still `true`. Use one of the two registrations, not both, or the boot-time routes stay on every domain and the tenant call does nothing.

An application that identifies tenants in the global middleware stack can leave `register_routes` on. The resolver then sees an initialized tenant on tenant hosts and null on central hosts.

## Login form

`<x-gatekeep::discovery-form />` is a normal POST form. It has no JavaScript. The email field posts to `gatekeep.discover`, and an optional `return-to` is sent only when `SafeRedirect` accepts it. A known domain redirects to that connection's login. An unknown domain is still the discover endpoint's `422` `no SSO` response.

`<x-gatekeep::sso-button :connection="$connection" />` is a link to `gatekeep.login`. Without a connection it is a submit button, which is what the discovery form uses. The label is escaped. `return-to` is omitted when it is not a relative path or an allow-listed host.

Publish the views with `php artisan vendor:publish --tag=gatekeep-views`.

## Enforced domains

Alias `gatekeep.sso-required` is `Gatekeep\Http\Middleware\RedirectIfSsoRequired`. Attach it to the password login route:

```php
Route::post('/login', [LoginController::class, 'store'])->middleware('gatekeep.sso-required');
```

The middleware reads the `email` field. A domain is enforced when its enabled connection has `provisioning.enforce_sso` set to boolean true. If that key is absent, `gatekeep.enforce_sso` is used, and that defaults to false. Any other value, including the string `"true"`, does not enforce SSO. A connection can set `enforce_sso` to false while the global flag is true.

An enforced domain redirects to that connection's SSO login and does not run the password action. The password is not copied onto the redirect. An unsafe `return_to` is dropped. A login form with no email, an unknown domain, and a disabled connection continue to password login.
