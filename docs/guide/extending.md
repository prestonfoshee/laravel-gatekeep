# Custom resolvers and drivers

## Resolvers

A resolver implements `Gatekeep\Contracts\TenantResolver`. Return a tenant key, or `null` so the next resolver runs. An empty string is treated as a miss.

```php
namespace App\Sso;

use Gatekeep\Contracts\TenantResolver;
use Illuminate\Http\Request;

final class HeaderTenantResolver implements TenantResolver
{
    public function resolve(Request $request, ?string $email = null): ?string
    {
        $tenantKey = $request->header('X-Tenant');

        return is_string($tenantKey) && $tenantKey !== '' ? $tenantKey : null;
    }
}
```

Register it in `config/gatekeep.php`. The default order is `StanclTenantResolver`, `EmailDomainResolver`, then `SubdomainResolver`. `StanclTenantResolver` returns null until tenancy is initialized, including when stancl is not installed. Do not put `ChainResolver` in this list. The package builds the chain from the list.

```php
'resolvers' => [
    App\Sso\HeaderTenantResolver::class,
    Gatekeep\Resolvers\EmailDomainResolver::class,
    Gatekeep\Resolvers\SubdomainResolver::class,
],
```

Each class is resolved from the container and has to implement the contract. `EmailDomainResolver` reads the `email` input and looks up an enabled connection domain. `SubdomainResolver` reads `GATEKEEP_BASE_DOMAIN` and returns the leftmost label of the host.

`/sso/discover` asks the chain for a tenant key, then loads that tenant's connection for the email domain. A resolver that returns a tenant key the email domain does not belong to will not invent a connection.

## Drivers

`Gatekeep::extend()` replaces a protocol driver. The login route asks for `saml` or `oidc`, which are the `Protocol` enum values. Call `extend` from `AppServiceProvider::boot()` so it replaces the binding the package registered.

```php
use App\Sso\MySamlDriver;
use Gatekeep\Facades\Gatekeep;

public function boot(): void
{
    Gatekeep::extend('saml', fn () => app(MySamlDriver::class));
}
```

`MySamlDriver` has to implement `Gatekeep\Contracts\ProtocolDriver`: `protocol()` returns `Protocol::Saml`, `redirect()` starts the login, `handleCallback()` returns an `SsoUser` or throws `SsoException`, and `metadata()` returns the SP metadata response or `null`. A name other than `saml` or `oidc` is available from `Gatekeep::driver('custom')` and is not selected by the login route.

The same `SsoUser` goes through `AttributeMapper` and `UserProvisioner`. You do not reimplement provisioning inside the driver.

## Provisioner and attribute map

The provisioner class is `gatekeep.provisioning.provisioner`, defaulting to `DefaultUserProvisioner`. Your class implements `Gatekeep\Contracts\UserProvisioner`. A missing class or a class that does not implement the contract fails the login with `ProvisioningDenied`.

The attribute mapper is the container binding for `Gatekeep\Contracts\AttributeMapper`. The default `ConfigurableAttributeMapper` reads `attribute_map.preset`: `okta`, `entra`, `google`, or `generic`. An unknown preset uses the generic keys. Per-connection `email`, `first_name`, `last_name`, and `groups` lists replace the preset for that field.

Rebind the mapper in `AppServiceProvider::register()`, after the package provider has registered the default:

```php
use App\Sso\MyAttributeMapper;
use Gatekeep\Contracts\AttributeMapper;

$this->app->singleton(AttributeMapper::class, MyAttributeMapper::class);
```

Group names from the mapped attributes are passed to a hook you register once:

```php
Gatekeep::mapGroupsUsing(function (array $groups, $user, $connection): void {
    $user->syncRoles($groups);
});
```

The hook is skipped when it was not registered. The raw assertion and the ID token are not passed to it.
