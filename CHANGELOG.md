# Changelog

## Unreleased

## [1.0.0] - 2026-12-06

### Added

- VitePress docs in `docs/` for install, a quick start, Okta, Entra, Keycloak, custom resolvers and drivers, the security model, and upgrades. GitHub Pages deploys the site from `main`.
- A Pest coverage gate at 90 percent (`composer test:coverage`) and mutation testing of `ConnectionConfigValidator` and `IdTokenValidator` (`composer test:mutate`).
- `docs/security-checklist.md`, mapping each Section 8 control to the Pest test that covers it, and a `SECURITY.md` disclosure policy.
- A release workflow that publishes a GitHub release from the matching changelog section when a `v*.*.*` tag is pushed, or when the workflow is run on `main`. It notifies Packagist when `PACKAGIST_USERNAME` and `PACKAGIST_TOKEN` are set.
- README badges for the test workflow, the coverage gate, PHPStan level max, and the Packagist version.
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

- The core package and `packages/admin` no longer set `version` in `composer.json`. A committed `dev-main` version makes Composer skip the `v1.0.0` tag. Path installs still resolve as `dev-main` through `options.versions` on the demo and monorepo path repositories.
- Support Laravel 12 and 13 only. Laravel 11 is end of life, and Composer blocks every 11.x release.
