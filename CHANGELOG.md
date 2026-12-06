# Changelog

## Unreleased

### Added

- A `demo/` Breeze React app with seeded Acme (Keycloak SAML) and Globex (Keycloak OIDC) tenants, `docker-compose.yml` (app, Postgres, Keycloak), and a Playwright workflow that logs in through both. Okta developer and Entra free-tenant notes are in `demo/docs/`.
- Optional `packages/admin` Inertia and React UI for connections, metadata import, the attribute map, a connection test, and the login-attempt log. It is authorized with the `manageSso` gate and scoped to the current tenant. Prebuilt Vite assets ship with the package. Inertia is not a dependency of the core package.
- Optional `StanclTenantResolver` for stancl/tenancy. The package is suggested, not required. The resolver returns the current tenant only when tenancy is initialized, so central domains still use email and subdomain resolution. See `docs/tenancy.md`.
- Blade components `<x-gatekeep::sso-button />` and `<x-gatekeep::discovery-form />`, and `Gatekeep::routes()` for registering SSO routes inside a tenant middleware group.
- `RedirectIfSsoRequired` (`gatekeep.sso-required`) redirects password login for an enforced domain to SSO.
- JIT provisioning through `DefaultUserProvisioner`, with safe email linking, Okta, Entra, Google, and generic attribute presets, group mapping, and login events.
- IdP-initiated SAML login, disabled by default, with a per-connection override. Unsolicited responses are accepted only when they omit `InResponseTo`.
- Identity-provider metadata import from an XML upload or an HTTPS URL, with SSRF, XXE, and size limits, plus `gatekeep:refresh-metadata` and the `IdpMetadataRefreshed` and `IdpCertificateChanged` events.
- Overlapping IdP certificate validation, and service-provider certificate rotation via `gatekeep:sp-cert:generate`, `gatekeep:sp-cert:promote`, and `gatekeep:sp-cert:retire`.
- SP-initiated SAML login through `onelogin/php-saml` v4, including discovery, the assertion consumer, signed service-provider metadata, replay guards, and `gatekeep:prune`.
- Package skeleton with a Laravel service provider, Pest and Testbench, Larastan at level max, Pint, and GitHub Actions for the PHP and Laravel matrix.
- Domain models, publishable config and migrations, tenant resolvers, and a driver manager skeleton. Connection config and service-provider private keys are encrypted at rest.

### Changed

- Support Laravel 12 and 13 only. Laravel 11 is end of life, and Composer blocks every 11.x release.
