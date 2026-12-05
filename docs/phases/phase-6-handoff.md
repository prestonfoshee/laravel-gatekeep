# Phase 6 handoff

Phase 6 is on `cursor/phase-6-tenancy`, branched from `origin/main` at `607a3df` (merge of pull request #5). The implementation commit is `feat(phase-6): add the stancl resolver, SSO login form, and enforced-domain redirects`. `origin/main` does not contain this branch until that pull request merges.

## Read first

1. This file.
2. `docs/SPEC.md` Phase 7.
3. `docs/tenancy.md`, `src/Integrations/Stancl/StanclTenantResolver.php`, `src/Http/Middleware/RedirectIfSsoRequired.php`, and `src/Gatekeep.php` (`routes()`).

If this note and the code disagree, trust the code.

## What Phase 6 shipped

- `StanclTenantResolver` is first in `gatekeep.resolvers`, ahead of `EmailDomainResolver` and `SubdomainResolver`. It returns a tenant key only when `Stancl\Tenancy\Tenancy` exists, the container returns that class, `initialized` is exactly `true`, and `tenant` implements `Stancl\Tenancy\Contracts\Tenant`. Otherwise it returns null and the chain continues. Integer keys are cast to strings. Empty and whitespace-only keys are ignored. The constructor's class name defaults to `Tenancy::class` and is guarded with `class_exists`, so a missing package does not fatal.
- `stancl/tenancy` `^3.10` is a suggest and a dev dependency. It is not in `require`. 3.10.0 is the first release whose `illuminate/support` constraint includes Laravel 12 and 13, so prefer-lowest stays on a release the matrix can install. Do not move it to `require`, and do not widen it below `^3.10`.
- The package's `TenancyServiceProvider` binds `Tenancy` as a singleton. Without that provider, `app(Tenancy::class)` builds a new uninitialized instance on every call and the resolver never sees the current tenant. Laravel package discovery registers the provider in a normal app. Testbench's `ignorePackageDiscoveriesFrom()` is `['*']`, so the suite does not boot stancl unless a test calls `$this->app->register(TenancyServiceProvider::class)`. `initialize()` on the package class does not switch the database. Database switching is the application's published tenancy provider, which listens for `TenancyInitialized`. The tests initialize a stub tenant and do not create tenant databases.
- `gatekeep.register_routes` defaults to `true`. `GatekeepServiceProvider` no longer uses Spatie's `hasRoute()`. `packageBooted()` calls `Gatekeep::routes()`, which requires `routes/gatekeep.php` once. A second call returns immediately, so it cannot move routes that were already registered into a tenant group. Set `register_routes` to `false` and call `Gatekeep::routes()` inside the stancl tenant middleware group (`InitializeTenancyByDomain` and `PreventAccessFromCentralDomains`) when SSO should run only after tenancy is initialized. Central domains leave tenancy uninitialized, so the email and subdomain resolvers still run. `routes()` refreshes the router's name and action lookups after the require. Fluent `->name()` is not visible to `Route::has()` until that refresh when routes are added after boot.
- `<x-gatekeep::sso-button />` links to `gatekeep.login` when it is given a connection id or an `SsoConnection`. Without a connection it is a submit button. `<x-gatekeep::discovery-form />` is a POST form to `gatekeep.discover` with a CSRF field, an email input, and no JavaScript. Both pass `return-to` through `SafeRedirect` and omit it when the target is not a relative path or an allow-listed host. The discover endpoint still returns `422` `no SSO` for an unknown domain. Views publish with `--tag=gatekeep-views`.
- `RedirectIfSsoRequired` is aliased as `gatekeep.sso-required`. Put it on the password login route. A domain is enforced when `forDomain()` finds an enabled connection and `provisioning.enforce_sso` is boolean `true`. If that key is absent, `gatekeep.enforce_sso` is used, and it defaults to `false`. Any other value does not enforce. A connection value of `false` wins over the global flag. The redirect goes to `gatekeep.login` for that connection. The password is not copied onto the redirect. An unsafe `return_to` is dropped. A request with no email continues to the password action.

## Already done that Phase 7 must keep

Do not change `DefaultUserProvisioner`, `ConfigurableAttributeMapper`, `AssertionConsumerServiceController`, `CsrfExemption`, or the `defined()` check around `ValidationError::MISSING_DESTINATION`. Do not add the OIDC callback to the CSRF exemption. It is a GET.

`web-token/jwt-library` stays `^4.3`. `stancl/tenancy` stays out of `require`. `composer.lock` is gitignored.

The admin UI is a separate package. Do not add Inertia, React, or Vite to the core package's `require`. Core SSO routes stay in `routes/gatekeep.php`.

## Where Phase 7 plugs in

| Piece | Current state |
| --- | --- |
| Admin UI | No `packages/admin`, no Inertia pages, no `manageSso` gate. |
| Connections | `SsoConnection` is the record to edit. `config` is an encrypted array. Domains are normalized and unique. `provisioning.enforce_sso` is the enforcement flag from Phase 6. |
| Metadata | `MetadataImporter` and `gatekeep:refresh-metadata` already import SAML metadata. The admin upload/URL action should call them. |
| Routes | `Gatekeep::routes()` is idempotent and refreshes name lookups. Admin routes belong to the admin package, not this file. |
| Audit | `LoginAttempt` rows exist. There is no tenant-scoped admin query yet. |

## Compatibility traps

- `composer.lock` is gitignored. CI resolves dependencies itself. The matrix is PHP 8.2–8.4 with Laravel 12, and PHP 8.3–8.4 with Laravel 13, each at prefer-lowest and prefer-stable. `composer analyse` is PHPStan level max with `--memory-limit=512M`. Pest 3 covers Laravel 12. Laravel 13 uses Pest 4.
- `web-token/jwt-library` 4.0.0 requires PHP 8.3. The constraint is `^4.3` so PHP 8.2 resolves a 4.3 release (`php >= 8.2`). Do not widen it back to `^4.0`.
- Laravel 12 has no `Illuminate\Foundation\Http\Middleware\PreventRequestForgery`. `Gatekeep\Http\CsrfExemption` exempts `ValidateCsrfToken` on Laravel 12 and `PreventRequestForgery` on Laravel 13. Keep using it.
- prefer-lowest installs `onelogin/php-saml` 4.3.1. That release has no `ValidationError::MISSING_DESTINATION`. Referencing the constant is a fatal error. `SamlErrorMapper` reads it only when `defined()`. Do the same for any constant added after 4.3.
- `Http::fake()` appends stubs. A later fake does not replace an earlier catch-all. OIDC tests swap a new HTTP factory in `fakeOidc()` before each stub.
- Testbench does not discover `stancl/tenancy`. A test that needs the current tenant must register `TenancyServiceProvider` and initialize the singleton. Do not boot tenant databases in the core suite.
- Phase 6's suite was 266 tests. `composer test`, `composer analyse`, and `composer format -- --test` were green before the pull request.

## Out of scope

The admin UI is Phase 7. The demo app, SCIM, single logout, and DNS TXT domain verification stay later.

## Checks

Before the pull request:

```text
composer test
composer analyse
composer format -- --test
```

## When Phase 7 is done

Write `docs/phases/phase-7-handoff.md` in this shape, commit it in the `feat(phase-7)` commit, push the branch, and open the pull request yourself. The Phase 8 prompt must tell that agent to fetch, branch from `origin/main`, commit, push, and open the pull request itself.

## Dispatch prompt

Paste this into a new agent after the Phase 6 pull request is merged. The agent does every git operation.

```text
Implement Phase 7 only. You do every git operation yourself: fetch, branch, commit, push, and open the pull request. Do not ask me to commit, pull, push, create a branch, or merge.

The repo is /Users/prestonfoshee/dev/laravel-gatekeep. git fetch origin. Phase 7 starts from origin/main, which must already contain the feat(phase-6) commit and docs/phases/phase-6-handoff.md. If origin/main does not contain that file, stop and say the Phase 6 pull request is not merged. Do not branch from cursor/phase-6-tenancy and do not push to main.

Read docs/phases/phase-6-handoff.md and docs/SPEC.md Phase 7 before editing. If the handoff and the code disagree, trust the code.

Create and switch to cursor/phase-7-admin from origin/main. Implement Phase 7 as a separate package in packages/admin: an Inertia + React + TypeScript admin UI for connections, metadata import, the attribute map, a test connection, and the login-attempt log. Authorize it with the manageSso gate and scope it to the tenant. Ship prebuilt Vite assets. Cover the controllers with Pest and cover two or three key components with Vitest and Testing Library.

Do not add Inertia, React, or Vite to the core package require. Do not change DefaultUserProvisioner, ConfigurableAttributeMapper, AssertionConsumerServiceController, CsrfExemption, or the php-saml 4.3 MISSING_DESTINATION defined() check. Do not move stancl/tenancy into require. Leave the demo app and SCIM for later phases. composer.lock is gitignored. CI is PHP 8.2–8.4 with Laravel 12 and PHP 8.3–8.4 with Laravel 13, prefer-lowest and prefer-stable. Pest 3 on Laravel 12, Pest 4 on Laravel 13. web-token/jwt-library stays at ^4.3.

Finish with composer test, composer analyse, and composer format -- --test all green. Write docs/phases/phase-7-handoff.md in the same shape as the Phase 6 handoff. Its dispatch prompt must tell the Phase 8 agent to fetch, branch from origin/main, commit, push, and open the pull request itself. Commit that file in the feat(phase-7) commit, push with git push -u origin HEAD, open a pull request to main with gh pr create, and reply with the URL.
```
