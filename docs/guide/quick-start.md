# Quick start

After [installing](/guide/install), point Gatekeep at your user model and add the identity trait. `DefaultUserProvisioner` writes `email`, `first_name`, and `last_name`. It does not set a password, so `password` has to be nullable or JIT creation fails. The demo keeps Breeze's `name` column and fills it from those two parts.

```php
use Gatekeep\Concerns\HasSsoIdentities;
use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    use HasSsoIdentities;

    protected $fillable = [
        'name',
        'first_name',
        'last_name',
        'email',
        'password',
    ];
}
```

`config/gatekeep.php` uses `App\Models\User` and the `web` guard. A successful login redirects to `gatekeep.home`, which defaults to `/dashboard`.

Create one enabled connection. The id is a ULID. The service-provider entity id defaults to the metadata URL for that id, `https://{host}/sso/saml/{connection}/metadata`. The assertion consumer is `https://{host}/sso/saml/{connection}/acs`.

```php
use Gatekeep\Enums\Protocol;
use Gatekeep\Models\SsoConnection;

SsoConnection::query()->create([
    'tenant_key' => 'acme',
    'name' => 'Acme',
    'protocol' => Protocol::Saml,
    'enabled' => true,
    'domains' => ['acme.com'],
    'attribute_map' => ['preset' => 'generic'],
    'config' => [
        'idp_entity_id' => 'https://idp.acme.com/entity',
        'sso_url' => 'https://idp.acme.com/sso/saml',
        'x509_certs' => [$idpCertificate],
    ],
]);
```

`config` is encrypted at rest. `domains` is the list `EmailDomainResolver` matches. Put the discovery form on the login page:

```blade
<x-gatekeep::discovery-form />
```

That form posts the email to `/sso/discover` with no JavaScript. A known domain redirects to `/sso/{connection}/login`. An unknown domain returns `422` with `no SSO`. Publish the views with `php artisan vendor:publish --tag=gatekeep-views` when you want to change the markup.

An OIDC connection uses the same domains and a different config. Leave `redirect_uri` empty to use `/sso/oidc/{connection}/callback`.

```php
SsoConnection::query()->create([
    'tenant_key' => 'globex',
    'name' => 'Globex',
    'protocol' => Protocol::Oidc,
    'enabled' => true,
    'domains' => ['globex.com'],
    'attribute_map' => ['preset' => 'generic'],
    'config' => [
        'issuer' => 'https://idp.globex.com/realms/globex',
        'client_id' => 'globex',
        'client_secret' => $clientSecret,
    ],
]);
```

The issuer has to be `https://`. Discovery, the token endpoint, and JWKS are read from that issuer. PKCE is on by default.

Provider-specific field lists are in the [Okta](/guide/okta), [Entra](/guide/entra), and [Keycloak](/guide/keycloak) guides. To force SSO for a domain, set `provisioning.enforce_sso` to boolean `true` on the connection and add the `gatekeep.sso-required` middleware to the password login route. The string `"true"` does not enforce SSO.
