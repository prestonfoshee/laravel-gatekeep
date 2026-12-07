# Phase 9 handoff

Phase 9 is on `cursor/phase-9-release`, branched from `origin/main` at `8c4e510` (merge of pull request #8). The implementation commit is `feat(phase-9): add the docs site, coverage gates, and the v1.0.0 release workflow`. `origin/main` does not contain this branch until that pull request merges. Nothing has been tagged `v1.0.0`.

## Read first

1. This file.
2. `docs/SPEC.md` stretch goals. Numbered phases end at Phase 9.
3. `docs/guide/upgrade.md`, `CHANGELOG.md`, `.github/workflows/release.yml`, and `docs/security-checklist.md`.

If this note and the code disagree, trust the code.

## What Phase 9 shipped

- VitePress 1.6 lives in `docs/` (`docs/package.json`, `docs/package-lock.json`). `npm run docs:build` writes `docs/.vitepress/dist`. The site base is `/laravel-gatekeep/`. `SPEC.md` and `phases/**` are excluded from the site. Guides: install, quick start, Okta, Entra, Keycloak, custom resolvers and drivers, security model, upgrade. `docs/tenancy.md` stays the tenancy reference and is linked from the sidebar. `.github/workflows/docs.yml` builds on pull requests and deploys to GitHub Pages only from `main`.
- `composer test:coverage` is `pest --coverage --min=90`. Measured line coverage of `src/` is 94.2% with PCOV on PHP 8.4 (391 tests, 1541 assertions). `.github/workflows/coverage.yml` runs that on PHP 8.4. The matrix in `.github/workflows/tests.yml` still sets `coverage: none`. `composer test` does not collect coverage.
- `composer test:mutate` runs `pest --mutate --covered-only --min=65` on `Gatekeep\Validation\ConnectionConfigValidator` and `Gatekeep\Oidc\IdTokenValidator`. The measured score is 71.04% (130 killed, 53 survived). Pest prints the survivors as `UNTESTED`. They are equivalent mutants: JSON depth, base64url padding, `AlgorithmManager` entries for algorithms the suite does not successfully verify, and `config()` defaults that apply only when the key is absent. The floor is 65 so those survivors do not fail CI. `.github/workflows/mutation.yml` runs the same command on PHP 8.4 with PCOV. Do not add `mutates()` calls inside test files. Pest 3 on PHP 8.2 would fail to load them. `pest-plugin-mutate` comes with Pest. It is not a direct dependency.
- `docs/security-checklist.md` maps each Section 8 control to the Pest test that covers it. DNS TXT verification is listed as not implemented. `SECURITY.md` points at GitHub private advisories.
- `.github/workflows/release.yml` creates a GitHub release from the `## [x.y.z]` section of `CHANGELOG.md` when a `v*.*.*` tag is pushed, or when the workflow is dispatched on `main` (default version `1.0.0`). A dispatch on `main` creates the tag if it is missing and pushes it. The Packagist update runs only when `PACKAGIST_USERNAME` and `PACKAGIST_TOKEN` are set. Do not tag `v1.0.0` from this branch.
- README badges: the test workflow, the coverage workflow, PHPStan level max, and the Packagist version. The version badge stays empty until the package is on Packagist and `v1.0.0` is tagged from `main`.
- The core package and `packages/admin` no longer set `"version": "dev-main"`. Composer skips a tag when `composer.json` `version` normalizes to something other than that tag, so a committed `dev-main` would drop `v1.0.0` on Packagist. Path installs stay on `dev-main` through `options.versions` in the root `composer.json` and `demo/composer.json`.

## Already done that the next change must keep

Do not change `DefaultUserProvisioner`, `ConfigurableAttributeMapper`, `AssertionConsumerServiceController`, `CsrfExemption`, or the `defined()` check around `ValidationError::MISSING_DESTINATION`. Do not add the OIDC callback to the CSRF exemption. It is a GET.

Do not add Inertia, React, or Vite to the core package `require`. The admin UI stays in `packages/admin`. Do not move `stancl/tenancy` into `require`. `web-token/jwt-library` stays `^4.3`. `composer.lock` is gitignored, including `demo/composer.lock`. `docs/package-lock.json` and `demo/package-lock.json` are committed. `docs/node_modules` and `docs/.vitepress/dist` are gitignored.

Do not put a `version` field back into either package `composer.json`. Keep the path-repository `options.versions` pins at `dev-main`.

Keep the Acme and Globex connection ids, entity id, ACS URL, and OIDC redirect URI aligned between `DemoTenants` and `demo/keycloak/realm.json`. Do not put an `L` in the Globex ULID.

Core SSO routes stay in `routes/gatekeep.php`. Admin routes stay in the admin package.

The host PHP install used for `composer test` has no PCOV or Xdebug. PHPUnit 12 does not collect coverage under phpdbg. Coverage and mutation were measured in a PHP 8.4 container with PCOV. CI does the same through `shivammathur/setup-php`.

## Where the next work plugs in

| Piece | Current state |
| --- | --- |
| Single logout | No SAML logout route and no OIDC RP-initiated logout. `routes/gatekeep.php` has discovery, SAML metadata, the ACS, the OIDC callback, and login. |
| SCIM | No SCIM routes or models. |
| DNS TXT | `sso_connection_domains.verified_at` exists. Nothing writes it from a TXT lookup. `docs/security-checklist.md` says verification is not implemented. |
| Release | The workflow is the deliverable. `v1.0.0` is not tagged. Packagist is not submitted. GitHub Pages deploys only after this workflow is on `main` and the repository Pages source is GitHub Actions. |
| Docs | `docs/` builds with VitePress. Guides are `docs/guide/*.md`. The published URL, once Pages is enabled, is `https://prestonfoshee.github.io/laravel-gatekeep/`. |

## Compatibility traps

- `composer.lock` is gitignored. CI resolves dependencies itself. The matrix is PHP 8.2–8.4 with Laravel 12, and PHP 8.3–8.4 with Laravel 13, each at prefer-lowest and prefer-stable. `composer analyse` is PHPStan level max with `--memory-limit=512M`. Pest 3 covers Laravel 12. Laravel 13 uses Pest 4. PHPStan paths are `src`, `packages/admin/src`, and `tests/Fixtures/User.php`. The demo app is outside that analysis.
- `inertiajs/inertia-laravel` `^3.1.1` is the lowest release in this line that allows PHP 8.2 and Laravel 12 and 13. prefer-lowest installs 3.1.1. Do not widen it below that. The demo's `@inertiajs/react` 3.x requires React 19.
- `web-token/jwt-library` 4.0.0 requires PHP 8.3. The constraint is `^4.3` so PHP 8.2 resolves a 4.3 release (`php >= 8.2`). Do not widen it back to `^4.0`.
- Laravel 12 has no `Illuminate\Foundation\Http\Middleware\PreventRequestForgery`. `Gatekeep\Http\CsrfExemption` exempts `ValidateCsrfToken` on Laravel 12 and `PreventRequestForgery` on Laravel 13. Keep using it.
- prefer-lowest installs `onelogin/php-saml` 4.3.1. That release has no `ValidationError::MISSING_DESTINATION`. Referencing the constant is a fatal error. `SamlErrorMapper` reads it only when `defined()`. Do the same for any constant added after 4.3.
- A `version` field of `dev-main` makes Composer skip the `v1.0.0` tag. Leave the field unset. Path repositories pin `dev-main` with `options.versions`.
- `Http::fake()` appends stubs. A later fake does not replace an earlier catch-all. OIDC tests swap a new HTTP factory in `fakeOidc()` before each stub. Admin OIDC tests do the same with `Http::swap(new Factory)` before `Http::fake()`.
- Testbench does not discover package providers (`ignorePackageDiscoveriesFrom()` is `['*']`). Admin tests register `Inertia\ServiceProvider`, `GatekeepServiceProvider`, and `GatekeepAdminServiceProvider`. A test that needs the current stancl tenant must register `TenancyServiceProvider` and initialize the singleton. Do not boot tenant databases in the core suite.
- On a case-sensitive filesystem, `tests/Fixtures/User.php` and `tests/fixtures/*.xml` are different directories. macOS APFS is not. A Linux checkout has both. Do not rename either one.
- `assertInertia` looks for a page file under `inertia.pages.paths`. The admin provider appends its `Pages` directory during boot. The demo appends `resource_path('js/Pages')` in a `booted` callback. Replacing the array drops the admin pages on Linux, where `Pages` and `pages` are different directories.
- Spatie does not run package migrations unless `runsMigrations()` is set. The demo commits published copies. A fresh `migrate` in the demo must create the `sso_*` tables without a manual `vendor:publish`.
- `php artisan serve` passes environment variables through only when `.env` is missing. With a `.env` file, the HTTP process reads that file. Compose settings that the login needs (`APP_KEY`, the Postgres connection, `SESSION_SAME_SITE=none`, `SESSION_SECURE_COOKIE`, `GATEKEEP_BASE_DOMAIN=test`) have to be in `.env` or `.env.example`.
- Phase 9's root suite was 391 tests (1541 assertions). Line coverage of `src/` was 94.2%. The mutation score on the two validators was 71.04% against a floor of 65. `composer test`, `composer analyse`, and `composer format -- --test` were green before the pull request.

## Out of scope

Single logout, SCIM, and DNS TXT verification stay later. So do the health dashboard, OpenTelemetry, encrypted assertions, and issuing a Passport or Sanctum token after SSO. Tagging `v1.0.0` and submitting the package to Packagist happen from `main` after this pull request merges, not on the feature branch.

## Checks

Before the pull request:

```text
composer test
composer analyse
composer format -- --test
```

Coverage and mutation need PCOV or Xdebug, and they are separate workflows:

```text
composer test:coverage
composer test:mutate
```

The docs site builds with `npm ci` and `npm run docs:build` in `docs/`. The admin UI also has `npm test` in `packages/admin`. CI runs that in `.github/workflows/admin.yml`. The Keycloak login job is `.github/workflows/e2e.yml`.

## When the next change is done

Write the next handoff in this shape, including the stretch goals that remain. Commit it in the same commit as the work, push the branch, and open the pull request yourself. That file's dispatch prompt must tell the next agent to fetch, branch from `origin/main`, commit, push, and open the pull request itself.

## Dispatch prompt

Paste this into a new agent after the Phase 9 pull request is merged. The agent does every git operation.

```text
Implement SAML HTTP-Redirect single logout and OIDC RP-initiated logout only. You do every git operation yourself: fetch, branch, commit, push, and open the pull request. Do not ask me to commit, pull, push, create a branch, or merge.

The repo is /Users/prestonfoshee/dev/laravel-gatekeep. git fetch origin. Start from origin/main, which must already contain the feat(phase-9) commit and docs/phases/phase-9-handoff.md. If origin/main does not contain that file, stop and say the Phase 9 pull request is not merged. Do not branch from cursor/phase-9-release and do not push to main. Do not tag v1.0.0.

Read docs/phases/phase-9-handoff.md and the stretch goals in docs/SPEC.md before editing. If the handoff and the code disagree, trust the code.

Create and switch to a new branch from origin/main. Add SAML HTTP-Redirect single logout and OIDC RP-initiated logout. Leave SCIM and DNS TXT verification for later.

Do not change DefaultUserProvisioner, ConfigurableAttributeMapper, AssertionConsumerServiceController, CsrfExemption, or the php-saml 4.3 MISSING_DESTINATION defined() check. Do not add a version field back to composer.json. Keep the path repository options.versions pins at dev-main. Do not add Inertia, React, or Vite to the core package require. Do not move stancl/tenancy into require. composer.lock is gitignored. CI is PHP 8.2–8.4 with Laravel 12 and PHP 8.3–8.4 with Laravel 13, prefer-lowest and prefer-stable. Pest 3 on Laravel 12, Pest 4 on Laravel 13. web-token/jwt-library stays at ^4.3. The coverage gate stays at 90 percent. The mutation floor stays at 65 unless you remeasure both validators with PCOV and set the floor below the score you measured.

Finish with composer test, composer analyse, and composer format -- --test all green. Write a handoff in docs/phases/ in the same shape as docs/phases/phase-9-handoff.md. Its dispatch prompt must tell the next agent to fetch, branch from origin/main, commit, push, and open the pull request itself. Commit that file in the feature commit, push with git push -u origin HEAD, open a pull request to main with gh pr create, and reply with the URL.
```
