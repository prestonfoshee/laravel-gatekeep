# Phase 8 handoff

Phase 8 is on `cursor/phase-8-demo`, branched from `origin/main` at `30b4b1d` (merge of pull request #7). The implementation commit is `feat(phase-8): add the Keycloak demo app and browser login tests`. `origin/main` does not contain this branch until that pull request merges.

## Read first

1. This file.
2. `docs/SPEC.md` Phase 9, and Section 8 for the security checklist.
3. `demo/README.md`, `demo/app/Support/DemoTenants.php`, `demo/docker/entrypoint.sh`, `docker-compose.yml`, and `.github/workflows/e2e.yml`.

If this note and the code disagree, trust the code.

## What Phase 8 shipped

- `demo/` is a Laravel 12 Breeze React app (`gatekeep/demo`). It requires `prestonfoshee/laravel-gatekeep` and `prestonfoshee/laravel-gatekeep-admin` at `@dev` through path repositories (`../` and `../packages/admin`, symlink). Both packages declare `"version": "dev-main"` so a path install works in the Docker build, where `.git` is excluded, and on a branch other than `main`. Inertia, React, and Vite stay in the demo app and in `packages/admin`. They are not in the core `require`. The demo uses `inertiajs/inertia-laravel` `^3.1.1` (installed 3.8) and `@inertiajs/react` `^3.11`, which needs React 19.
- Two seeded tenants, fixed so the Keycloak clients in `demo/keycloak/realm.json` match the rows. Acme is SAML, tenant key `acme`, domain `acme.test`, connection `01JGKACME00000000000000001`. Globex is OIDC, tenant key `globex`, domain `globex.test`, connection `01JGKGBX000000000000000001`. Both ULIDs are Crockford (no I, L, O, or U). Users are `ada` / `password` (`ada@acme.test`, Ada Lovelace) and `grace` / `password` (`grace@globex.test`, Grace Hopper). Keycloak admin is `admin` / `admin`. The OIDC client id is `globex` and the demo secret is `globex-demo-secret`. JIT is on, `allowed_domains` is the tenant domain, and the attribute preset is `generic`.
- `docker-compose.yml` (project name `gatekeep`) runs Postgres 16, Keycloak 26.4 (`start-dev --import-realm`, realm file mounted at `/opt/keycloak/data/import/realm.json`), the app image from `demo/Dockerfile`, and nginx on `8443`. Nginx terminates TLS with `demo/certs/dev.crt` and `demo/certs/dev.key` (a local self-signed demo key, SAN `acme.test`, `globex.test`, `keycloak.test`) and proxies those names to the app and to Keycloak. The proxy network aliases are those three hostnames. The app trusts `X-Forwarded-*` so generated URLs are `https://…:8443`.
- OIDC discovery and the SAML issuer are `https://keycloak.test:8443/realms/gatekeep`. `OidcClient` rejects an issuer that is not public HTTPS, and it does not DNS-resolve the hostname, so `keycloak.test` is allowed. The SAML ACS is a cross-site POST, and the AuthnRequest id lives in the session, so the demo session cookie is `SameSite=None` and `Secure`. `demo:sync-keycloak` polls `http://keycloak:8080` (the container, not the proxy), copies the signing certificate onto the Acme connection, and fails startup unless discovery's `issuer` is the public HTTPS issuer. It does not use `MetadataImporter`, which blocks private addresses.
- `php artisan serve` drops process environment variables when `.env` exists. The entrypoint copies `.env.example` and writes `APP_KEY` from the container environment into that file before migrate, seed, and serve. It also deletes `bootstrap/cache/packages.php` and `services.php`. The image installs with `composer update --no-dev`, and a cache copied from a host that has `laravel/pail` makes `package:discover` fatal. `.dockerignore` excludes that cache, `vendor`, `node_modules`, `.env`, and `composer.lock`.
- Package migrations are published, not auto-run. The demo copies are `demo/database/migrations/2026_01_02_000001` through `000006`. Inertia 3's default page path is `resources/js/pages`. Breeze uses `resources/js/Pages`. `AppServiceProvider` appends the Breeze path after boot and does not remove the admin package path. The dashboard route is `auth` only, so a JIT user with a null password is not stopped by email verification. The login page links to `gatekeep.login` with `return_to=/dashboard` (`data-testid="sso-login"`). The dashboard shows the account name (`data-testid="account-name"`).
- Playwright (`demo/e2e/login.spec.js`, `@playwright/test` 1.65) signs Ada in through SAML and Grace in through OIDC. `.github/workflows/e2e.yml` adds the three hosts, runs `docker compose up -d --build --wait`, then `npx playwright test`. Locally the same spec passed on the compose network (2 tests). The host `/etc/hosts` file was not changed. CI uses the published port `8443` after writing the hosts line.
- Okta developer and Entra free-tenant notes are `demo/docs/okta.md` and `demo/docs/entra.md`. They are documentation only. The stack does not start those providers.
- Root `composer test` is 297 tests (the new one is `tests/Demo/KeycloakRealmTest.php`, which checks the realm file against `DemoTenants` and the compose file). The demo app's own PHPUnit suite is 27 tests and is not part of the root Pest run. `composer analyse` and `composer format -- --test` were green.

## Already done that Phase 9 must keep

Do not change `DefaultUserProvisioner`, `ConfigurableAttributeMapper`, `AssertionConsumerServiceController`, `CsrfExemption`, or the `defined()` check around `ValidationError::MISSING_DESTINATION`. Do not add the OIDC callback to the CSRF exemption. It is a GET.

Do not add Inertia, React, or Vite to the core package `require`. The admin UI stays in `packages/admin`. Do not move `stancl/tenancy` into `require`. `web-token/jwt-library` stays `^4.3`. `composer.lock` is gitignored in every directory, including `demo/composer.lock`. The demo image resolves PHP dependencies at build time. `demo/package-lock.json` is committed.

Keep the Acme and Globex connection ids, entity id, ACS URL, and OIDC redirect URI aligned between `DemoTenants` and `demo/keycloak/realm.json`. Do not put an `L` in the Globex ULID.

Core SSO routes stay in `routes/gatekeep.php`. Admin routes stay in the admin package.

## Where Phase 9 plugs in

| Piece | Current state |
| --- | --- |
| Docs site | No VitePress app. Guides that exist are the root README, `demo/README.md`, `demo/docs/okta.md`, `demo/docs/entra.md`, `docs/tenancy.md`, and `docs/SPEC.md`. |
| Coverage | `.github/workflows/tests.yml` sets `coverage: none`. There is no `--coverage --min=90` gate and no `pest --mutate` run. |
| Security checklist | Section 8 of `docs/SPEC.md` lists the controls. `SECURITY.md` is a short disclosure note. There is no document that maps each Section 8 item to a test. |
| Release | No `v1.0.0` tag, no release workflow, no Packagist webhook, no README badges. `CHANGELOG.md` has an Unreleased section. The `"version": "dev-main"` fields exist so path installs work. They are not a release version. |

## Compatibility traps

- `composer.lock` is gitignored. CI resolves dependencies itself. The matrix is PHP 8.2–8.4 with Laravel 12, and PHP 8.3–8.4 with Laravel 13, each at prefer-lowest and prefer-stable. `composer analyse` is PHPStan level max with `--memory-limit=512M`. Pest 3 covers Laravel 12. Laravel 13 uses Pest 4. PHPStan paths are `src`, `packages/admin/src`, and `tests/Fixtures/User.php`. The demo app is outside that analysis.
- `inertiajs/inertia-laravel` `^3.1.1` is the lowest release in this line that allows PHP 8.2 and Laravel 12 and 13. prefer-lowest installs 3.1.1. Do not widen it below that. The demo's `@inertiajs/react` 3.x requires React 19. Breeze started on React 18. `demo/package.json` pins React 19.
- `web-token/jwt-library` 4.0.0 requires PHP 8.3. The constraint is `^4.3` so PHP 8.2 resolves a 4.3 release (`php >= 8.2`). Do not widen it back to `^4.0`.
- Laravel 12 has no `Illuminate\Foundation\Http\Middleware\PreventRequestForgery`. `Gatekeep\Http\CsrfExemption` exempts `ValidateCsrfToken` on Laravel 12 and `PreventRequestForgery` on Laravel 13. Keep using it.
- prefer-lowest installs `onelogin/php-saml` 4.3.1. That release has no `ValidationError::MISSING_DESTINATION`. Referencing the constant is a fatal error. `SamlErrorMapper` reads it only when `defined()`. Do the same for any constant added after 4.3.
- `Http::fake()` appends stubs. A later fake does not replace an earlier catch-all. OIDC tests swap a new HTTP factory in `fakeOidc()` before each stub. Admin OIDC tests do the same with `Http::swap(new Factory)` before `Http::fake()`.
- Testbench does not discover package providers (`ignorePackageDiscoveriesFrom()` is `['*']`). Admin tests register `Inertia\ServiceProvider`, `GatekeepServiceProvider`, and `GatekeepAdminServiceProvider`. A test that needs the current stancl tenant must register `TenancyServiceProvider` and initialize the singleton. Do not boot tenant databases in the core suite.
- `assertInertia` looks for a page file under `inertia.pages.paths`. The admin provider appends its `Pages` directory during boot. The demo appends `resource_path('js/Pages')` in a `booted` callback. Replacing the array drops the admin pages on Linux, where `Pages` and `pages` are different directories.
- Spatie does not run package migrations unless `runsMigrations()` is set. The demo commits published copies. A fresh `migrate` in the demo must create the `sso_*` tables without a manual `vendor:publish`.
- `php artisan serve` passes environment variables through only when `.env` is missing. With a `.env` file, the HTTP process reads that file. Compose settings that the login needs (`APP_KEY`, the Postgres connection, `SESSION_SAME_SITE=none`, `SESSION_SECURE_COOKIE`, `GATEKEEP_BASE_DOMAIN=test`) have to be in `.env` or `.env.example`.
- Phase 8's root suite was 297 tests. The demo app's PHPUnit suite was 27 tests. Playwright was 2 tests. `composer test`, `composer analyse`, and `composer format -- --test` were green before the pull request.

## Out of scope

SCIM, single logout, and DNS TXT domain verification stay later. Phase 9 is the docs site, the coverage and mutation gates, the Section 8 checklist, and the release workflow.

## Checks

Before the pull request:

```text
composer test
composer analyse
composer format -- --test
```

The admin UI also has `npm test` in `packages/admin`. CI runs that in `.github/workflows/admin.yml`. The prebuilt files in `packages/admin/resources/dist` are committed, so the PHP matrix does not run Vite. The Keycloak login job is `.github/workflows/e2e.yml`. It builds the demo image, so it is slower than the PHP matrix.

## When Phase 9 is done

Write `docs/phases/phase-9-handoff.md` in this shape, including the stretch goals that remain, commit it in the `feat(phase-9)` commit, push the branch, and open the pull request yourself. That file's dispatch prompt must tell the next agent to fetch, branch from `origin/main`, commit, push, and open the pull request itself.

## Dispatch prompt

Paste this into a new agent after the Phase 8 pull request is merged. The agent does every git operation.

```text
Implement Phase 9 only. You do every git operation yourself: fetch, branch, commit, push, and open the pull request. Do not ask me to commit, pull, push, create a branch, or merge.

The repo is /Users/prestonfoshee/dev/laravel-gatekeep. git fetch origin. Phase 9 starts from origin/main, which must already contain the feat(phase-8) commit and docs/phases/phase-8-handoff.md. If origin/main does not contain that file, stop and say the Phase 8 pull request is not merged. Do not branch from cursor/phase-8-demo and do not push to main.

Read docs/phases/phase-8-handoff.md and docs/SPEC.md Phase 9 before editing. If the handoff and the code disagree, trust the code.

Create and switch to cursor/phase-9-release from origin/main. Implement Phase 9: a VitePress docs site (install, quick start, Okta, Entra, Keycloak, custom resolvers and drivers, security model, upgrade guide), a Pest coverage gate at 90 percent, mutation testing on the security validators, a security checklist that maps each Section 8 item to the test that covers it, a release workflow for v1.0.0 with changelog notes, and README badges for CI, coverage, PHPStan, and version.

Do not change DefaultUserProvisioner, ConfigurableAttributeMapper, AssertionConsumerServiceController, CsrfExemption, or the php-saml 4.3 MISSING_DESTINATION defined() check. Do not add Inertia, React, or Vite to the core package require. Do not move stancl/tenancy into require. Leave SCIM, single logout, and DNS TXT verification for later. composer.lock is gitignored. CI is PHP 8.2–8.4 with Laravel 12 and PHP 8.3–8.4 with Laravel 13, prefer-lowest and prefer-stable. Pest 3 on Laravel 12, Pest 4 on Laravel 13. web-token/jwt-library stays at ^4.3.

Finish with composer test, composer analyse, and composer format -- --test all green. Write docs/phases/phase-9-handoff.md in the same shape as the Phase 8 handoff. Its dispatch prompt must tell the next agent to fetch, branch from origin/main, commit, push, and open the pull request itself. Commit that file in the feat(phase-9) commit, push with git push -u origin HEAD, open a pull request to main with gh pr create, and reply with the URL.
```
