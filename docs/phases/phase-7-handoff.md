# Phase 7 handoff

Phase 7 is on `cursor/phase-7-admin`, branched from `origin/main` at `a49ff7c` (merge of pull request #6). The implementation commit is `feat(phase-7): add the Inertia admin UI for connections, metadata, and login attempts`. `origin/main` does not contain this branch until that pull request merges.

## Read first

1. This file.
2. `docs/SPEC.md` Phase 8.
3. `packages/admin/src/GatekeepAdminServiceProvider.php`, `packages/admin/src/Support/TenantContext.php`, `packages/admin/src/Support/ConnectionStore.php`, and `packages/admin/routes/admin.php`.

If this note and the code disagree, trust the code.

## What Phase 7 shipped

- `packages/admin` is the optional package `prestonfoshee/laravel-gatekeep-admin`. The root `composer.json` has a path repository and requires it in `require-dev` so the suite and CI can boot it. It is not in the core `require`. Its own `require` is `inertiajs/inertia-laravel` `^3.1.1` and `illuminate/support` `^12.4.1 || ^13.0`. It suggests the core package and does not require it: this repository is that package, and Composer will not install the root as a dependency of the path package. A host app must require both.
- Admin routes live in `packages/admin/routes/admin.php`, prefix `sso/admin` (`gatekeep-admin.route_prefix`), names `gatekeep.admin.*`. Core SSO routes stay in `routes/gatekeep.php`. `gatekeep-admin.register_routes` defaults to `true`. Set it to `false` and the provider does not load the file. Configured middleware defaults to `web` and `auth`. `HandleAdminInertia` and `AuthorizeManageSso` are always appended.
- `Gate::define('manageSso', ...)` takes the authenticated user and a tenant key. A missing user or an empty tenant key is denied. With no custom callback, any authenticated user may manage the resolved tenant. `GatekeepAdmin::authorizeUsing()` replaces that allow; the callback must return `true`. Defining `manageSso` again in `AppServiceProvider::boot()` replaces this gate, and `authorizeUsing` is then unused.
- `TenantContext` resolves the tenant from `StanclTenantResolver`, then `SubdomainResolver`, then `GatekeepAdmin::resolveTenantUsing()`. It does not call `EmailDomainResolver`. `?email=` cannot select another tenant. No tenant is `403`, not an empty index. Connection queries are `where('tenant_key', $tenant)`. Another tenant's id is `404`. Login attempts are the latest 50 rows whose connection belongs to that tenant. Rows with a null `sso_connection_id` are omitted.
- Inertia pages: connections list, create, and edit, plus the login-attempt log. The form has SAML and OIDC tabs, the attribute preset (`okta`, `entra`, `google`, `generic`) with optional overrides, and provisioning (`jit`, `update_on_login`, `enforce_sso`, `default_role`, `allowed_domains`). Blank attribute overrides are omitted so the preset still applies. `enforce_sso` is stored as a boolean. Edit shows the ACS URL, the SP metadata URL, and the OIDC callback URL, each with a copy button.
- `ConnectionConfigValidator` checks the protocol config before save. The OIDC client secret is write-only: a blank value on update keeps the stored secret, and the edit payload does not include it. Config remains encrypted. A SAML save with entity ID, SSO URL, and a certificate stores those fields. If those three are empty and a metadata URL is set, the save runs in a transaction, then `MetadataImporter::importFromUrl` replaces the placeholder; a failed import rolls the row back. If the three fields are filled, the URL is only stored for `gatekeep:refresh-metadata`. The import form on an existing SAML connection accepts an XML upload (`fromXml` + `apply`) or an HTTPS URL (`importFromUrl`). Private URLs and XXE documents still fail through the importer. OIDC connections cannot import SAML metadata.
- Test connection does not write. SAML validates the stored config and requires one certificate `openssl_x509_read` can parse. OIDC calls `OidcClient::discover`. The flash key is `connection_test`, shared to the page as `flash.test`. Failure messages are the fixed SSO or metadata strings, not the provider body or the certificate text.
- Vite output is committed at `packages/admin/resources/dist` (`manifest.json` plus hashed JS and CSS). `AdminAssets` reads the manifest. `AssetController` serves those files and rejects `..`. The root view is `gatekeep-admin::app`. Admin requests set `inertia.ssr.enabled` to false for that request only. The provider appends `packages/admin/resources/js/Pages` to `inertia.pages.paths` and does not replace the host app's paths. `assertInertia` finds the page components there.
- Pest covers the controllers: guests, tenant isolation, the email query, the gate, a custom resolver, disabled route registration, SAML and OIDC create and update, secrets, duplicate domains, metadata upload and URL import, private URL and XXE rejection, both connection tests, and the login-attempt log. Vitest and Testing Library cover `ConnectionForm`, `MetadataImportForm`, and `LoginAttemptLog`. `.github/workflows/admin.yml` runs `npm test` in `packages/admin`. The PHP suite is 296 tests. `composer test`, `composer analyse`, and `composer format -- --test` were green.

## Already done that Phase 8 must keep

Do not change `DefaultUserProvisioner`, `ConfigurableAttributeMapper`, `AssertionConsumerServiceController`, `CsrfExemption`, or the `defined()` check around `ValidationError::MISSING_DESTINATION`. Do not add the OIDC callback to the CSRF exemption. It is a GET.

Do not add Inertia, React, or Vite to the core package `require`. The admin UI stays in `packages/admin`. Do not move `stancl/tenancy` into `require`. `web-token/jwt-library` stays `^4.3`. `composer.lock` is gitignored.

Core SSO routes stay in `routes/gatekeep.php`. Admin routes stay in the admin package.

## Where Phase 8 plugs in

| Piece | Current state |
| --- | --- |
| Demo app | No `demo/` directory, no `docker-compose.yml`, no Keycloak realm. |
| Package install | The core package and `packages/admin` are path repositories. A demo app should require both that way. |
| Tenants | Seeded tenants are not in this repo. Subdomain resolution uses `gatekeep.subdomain.base_domain`. Stancl still resolves only after tenancy is initialized. |
| Admin UI | Optional. The demo can mount it, but Phase 8's acceptance is Keycloak login, not the admin screens. |
| E2E | No Playwright or Dusk workflow yet. |

## Compatibility traps

- `composer.lock` is gitignored. CI resolves dependencies itself. The matrix is PHP 8.2–8.4 with Laravel 12, and PHP 8.3–8.4 with Laravel 13, each at prefer-lowest and prefer-stable. `composer analyse` is PHPStan level max with `--memory-limit=512M`. Pest 3 covers Laravel 12. Laravel 13 uses Pest 4.
- `inertiajs/inertia-laravel` `^3.1.1` is the lowest release in this line that allows PHP 8.2 and Laravel 12 and 13. prefer-lowest installs 3.1.1. Do not widen it below that.
- `web-token/jwt-library` 4.0.0 requires PHP 8.3. The constraint is `^4.3` so PHP 8.2 resolves a 4.3 release (`php >= 8.2`). Do not widen it back to `^4.0`.
- Laravel 12 has no `Illuminate\Foundation\Http\Middleware\PreventRequestForgery`. `Gatekeep\Http\CsrfExemption` exempts `ValidateCsrfToken` on Laravel 12 and `PreventRequestForgery` on Laravel 13. Keep using it.
- prefer-lowest installs `onelogin/php-saml` 4.3.1. That release has no `ValidationError::MISSING_DESTINATION`. Referencing the constant is a fatal error. `SamlErrorMapper` reads it only when `defined()`. Do the same for any constant added after 4.3.
- `Http::fake()` appends stubs. A later fake does not replace an earlier catch-all. OIDC tests swap a new HTTP factory in `fakeOidc()` before each stub. Admin OIDC tests do the same with `Http::swap(new Factory)` before `Http::fake()`.
- Testbench does not discover package providers (`ignorePackageDiscoveriesFrom()` is `['*']`). Admin tests register `Inertia\ServiceProvider`, `GatekeepServiceProvider`, and `GatekeepAdminServiceProvider`. A test that needs the current stancl tenant must register `TenancyServiceProvider` and initialize the singleton. Do not boot tenant databases in the core suite.
- `assertInertia` looks for a page file under `inertia.pages.paths`. The admin provider appends its `Pages` directory during boot. A demo that ships its own Inertia pages should append its path too, not replace this one.
- Phase 7's suite was 296 tests. `composer test`, `composer analyse`, and `composer format -- --test` were green before the pull request. `npm test` in `packages/admin` was green (5 Vitest tests).

## Out of scope

The demo app, Keycloak, and browser E2E are Phase 8. SCIM, single logout, and DNS TXT domain verification stay later.

## Checks

Before the pull request:

```text
composer test
composer analyse
composer format -- --test
```

The admin UI also has `npm test` in `packages/admin`. CI runs that in `.github/workflows/admin.yml`. The prebuilt files in `packages/admin/resources/dist` are committed, so the PHP matrix does not run Vite.

## When Phase 8 is done

Write `docs/phases/phase-8-handoff.md` in this shape, commit it in the `feat(phase-8)` commit, push the branch, and open the pull request yourself. The Phase 9 prompt must tell that agent to fetch, branch from `origin/main`, commit, push, and open the pull request itself.

## Dispatch prompt

Paste this into a new agent after the Phase 7 pull request is merged. The agent does every git operation.

```text
Implement Phase 8 only. You do every git operation yourself: fetch, branch, commit, push, and open the pull request. Do not ask me to commit, pull, push, create a branch, or merge.

The repo is /Users/prestonfoshee/dev/laravel-gatekeep. git fetch origin. Phase 8 starts from origin/main, which must already contain the feat(phase-7) commit and docs/phases/phase-7-handoff.md. If origin/main does not contain that file, stop and say the Phase 7 pull request is not merged. Do not branch from cursor/phase-7-admin and do not push to main.

Read docs/phases/phase-7-handoff.md and docs/SPEC.md Phase 8 before editing. If the handoff and the code disagree, trust the code.

Create and switch to cursor/phase-8-demo from origin/main. Implement Phase 8: a demo/ Laravel app (Breeze React) with two seeded tenants, acme.test on Keycloak SAML and globex.test on Keycloak OIDC, docs for an Okta dev tenant and an Entra free tenant, and docker-compose.yml with the app, Postgres, and Keycloak importing demo/keycloak/realm.json. Add a Playwright or Laravel Dusk end-to-end job that logs in through Keycloak SAML and OIDC. Require the core package and packages/admin as path repositories. Do not add Inertia, React, or Vite to the core package require.

Do not change DefaultUserProvisioner, ConfigurableAttributeMapper, AssertionConsumerServiceController, CsrfExemption, or the php-saml 4.3 MISSING_DESTINATION defined() check. Do not move stancl/tenancy into require. Leave SCIM, single logout, and DNS TXT verification for later. composer.lock is gitignored. CI is PHP 8.2–8.4 with Laravel 12 and PHP 8.3–8.4 with Laravel 13, prefer-lowest and prefer-stable. Pest 3 on Laravel 12, Pest 4 on Laravel 13. web-token/jwt-library stays at ^4.3.

Finish with composer test, composer analyse, and composer format -- --test all green. Write docs/phases/phase-8-handoff.md in the same shape as the Phase 7 handoff. Its dispatch prompt must tell the Phase 9 agent to fetch, branch from origin/main, commit, push, and open the pull request itself. Commit that file in the feat(phase-8) commit, push with git push -u origin HEAD, open a pull request to main with gh pr create, and reply with the URL.
```
