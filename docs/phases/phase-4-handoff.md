# Phase 4 handoff

Phase 4 is on `cursor/phase-4-jit`, branched from `origin/main` at `e4553cc` (merge of pull request #3). The branch starts with `ba077c2` (`docs: add the Phase 3 handoff`). The implementation commit on top of that is `feat(phase-4): add JIT provisioning, attribute mapping, and login events`. `origin/main` does not contain this branch until that pull request merges.

## Read first

1. This file.
2. `docs/SPEC.md` Phase 5 and Section 8 (OIDC).
3. `src/Provisioning/DefaultUserProvisioner.php`, `src/Attributes/ConfigurableAttributeMapper.php`, and `src/Http/Controllers/AssertionConsumerServiceController.php`.

If this note and the code disagree, trust the code.

## What Phase 4 shipped

- `ConfigurableAttributeMapper` is bound to `AttributeMapper`. Presets are `generic` (the default), `okta`, `entra`, and `google`. Select one with `attribute_map.preset`. Keys `email`, `first_name`, `last_name`, and `groups` replace that field's preset names. An unknown preset uses `generic`.
- Entra reads the `schemas.xmlsoap.org` claim URIs for email, given name, and surname, and the Microsoft groups claim. Google reads `email`, `given_name`, `family_name`, and `groups`. Okta reads `email`/`login`, `firstName`, `lastName`, and `groups`/`Group`. Generic still reads the Phase 2 fixture names `email`, `first_name`, and `last_name`.
- `SamlDriver::userFrom()` maps through that mapper. NameID stays the subject. A missing email falls back to NameID. `SsoUser::$raw` is still OneLogin's attribute array and is not logged.
- `DefaultUserProvisioner` finds `SsoIdentity` by `(connection, subject)`, otherwise links an existing user by email only when that domain is on the connection and, if set, inside `provisioning.allowed_domains`. Otherwise it creates a user when JIT is on. A foreign domain is never linked. JIT off, or an `allowed_domains` list that excludes the email domain, throws `ProvisioningDenied`. Connection `provisioning.jit` and `provisioning.update_on_login` override the globals only when the key is present. Only boolean `true` turns a flag on.
- Name updates write `first_name` and `last_name` when `update_on_login` is on and the mapped name is non-null. The test user table has those columns. The package does not ship a users migration. `HasSsoIdentities` is the host trait, and `tests/Fixtures/User.php` uses it. `phpstan.neon.dist` scans that fixture so the trait is analysed.
- `Gatekeep::mapGroupsUsing()` stores one closure on the singleton. The provisioner calls it with the mapped groups, the user, and the connection. No closure means groups are ignored.
- `AssertionConsumerServiceController` still logs in, regenerates the session, and redirects through `SafeRedirect`. It now dispatches `SsoLoginAttempting` after a validated `SsoUser`, `SsoLoginSucceeded` after login, and `SsoLoginFailed` (subject null when the user was never parsed) from the `SsoException` catch. The provisioner dispatches `SsoUserProvisioned` for a created user and `SsoUserUpdated` when names are written. Payloads are the connection id, subject, and error code. They do not carry `SsoUser::$raw`, the assertion, tokens, or keys.
- SAML protocol tests still bind `RecordingProvisioner`. The missing-class case sets `gatekeep.provisioning.provisioner` to a class that does not exist.

## Already done that Phase 5 must keep

Do not change `DefaultUserProvisioner`, `ConfigurableAttributeMapper`, or the SAML ACS while adding OIDC. The acceptance bar is that discovery, login, and provisioning work for an OIDC connection without those changes. `ProtocolDriver::handleCallback()` already returns `SsoUser`, and `UserProvisioner::provision()` accepts that value.

`SsoLoginAttempting`, `SsoLoginSucceeded`, and `SsoLoginFailed` are dispatched only from the SAML ACS. An OIDC callback has to dispatch those same events around its own login. That is new code, not a change to the provisioner. If a callback cannot be added without editing the ACS or the provisioner, stop and explain why.

`config/gatekeep.php` already has `oidc.scopes` (`openid`, `email`, `profile`) and `oidc.use_pkce` (`true`). The Google and generic presets already read `email`, `given_name`, `family_name`, and `groups`.

## Where Phase 5 plugs in

| Piece | Current state |
| --- | --- |
| `ProtocolDriver` | `SamlDriver` is the only implementation. `DriverManager` extends `saml` only. |
| `routes/gatekeep.php` | The OIDC callback route from the spec is not registered. |
| `ConnectionConfigValidator` | Does not exist. SAML reads `config` as an encrypted array without a per-protocol validator. |
| Network | Metadata fetch uses Laravel `Http`. Tests fake it. OIDC discovery, token, and JWKS calls must use `Http::fake`. No real network. |

## Compatibility traps

- `composer.lock` is gitignored. CI resolves dependencies itself. The matrix is PHP 8.2–8.4 with Laravel 12, and PHP 8.3–8.4 with Laravel 13, each at prefer-lowest and prefer-stable. `composer analyse` is PHPStan level max with `--memory-limit=512M`. Pest 3 covers Laravel 12. Laravel 13 uses Pest 4.
- Laravel 12 has no `Illuminate\Foundation\Http\Middleware\PreventRequestForgery`. `Gatekeep\Http\CsrfExemption` exempts `ValidateCsrfToken` on Laravel 12 and `PreventRequestForgery` on Laravel 13. Keep using it.
- prefer-lowest installs `onelogin/php-saml` 4.3.1. That release has no `ValidationError::MISSING_DESTINATION`. Referencing the constant is a fatal error. `SamlErrorMapper` reads it only when `defined()`. Do the same for any constant added after 4.3.
- Do not add a dependency that `docs/SPEC.md` does not list. The spec allows `facile-it/php-openid-client` or `jumbojett/openid-connect-php` plus `web-token/jwt-library` for OIDC. Prefer the one that is still released, and say which one you chose.
- The host user model configured by `gatekeep.user_model` must be an Eloquent `Authenticatable` with `email`, `first_name`, and `last_name`.

## Out of scope

stancl/tenancy and the login form (Phase 6), the admin UI, the demo app, SCIM, single logout, and DNS TXT domain verification.

## Checks

Before the pull request:

```text
composer test
composer analyse
composer format -- --test
```

## When Phase 5 is done

Write `docs/phases/phase-5-handoff.md` in this shape, commit it in the `feat(phase-5)` commit, push the branch, and open the pull request yourself. The Phase 6 prompt must tell that agent to fetch, branch from `origin/main`, commit, push, and open the pull request itself.

## Dispatch prompt

Paste this into a new agent after the Phase 4 pull request is merged. The agent does every git operation.

```text
Implement Phase 5 only. You do every git operation yourself: fetch, branch, commit, push, and open the pull request. Do not ask me to commit, pull, push, create a branch, or merge.

The repo is /Users/prestonfoshee/dev/laravel-gatekeep. git fetch origin. Phase 5 starts from origin/main, which must already contain the feat(phase-4) commit and docs/phases/phase-4-handoff.md. If origin/main does not contain that file, stop and say the Phase 4 pull request is not merged. Do not branch from cursor/phase-4-jit and do not push to main.

Read docs/phases/phase-4-handoff.md and docs/SPEC.md (Phase 5 and Section 8) before editing. If the handoff and the code disagree, trust the code.

Create and switch to cursor/phase-5-oidc from origin/main. Implement OidcDriver behind ProtocolDriver: discovery, authorization code with PKCE, state and nonce in the session, token exchange, ID token validation with a cached JWKS, and userinfo merged into SsoUser. Add ConnectionConfigValidator for the per-protocol config. Reuse ConfigurableAttributeMapper. Cover rejection of bad state, nonce mismatch, wrong iss, wrong aud, expired tokens, alg=none, and an unknown kid that refreshes JWKS once and then fails. Http::fake every network call.

Do not change DefaultUserProvisioner or ConfigurableAttributeMapper. Do not change AssertionConsumerServiceController except if an OIDC callback truly cannot dispatch SsoLoginAttempting, SsoLoginSucceeded, and SsoLoginFailed any other way. If you must change it, explain why in the pull request. Keep CsrfExemption and the php-saml 4.3 MISSING_DESTINATION defined() check alone.

Leave tenancy, the login form, and the admin UI for later phases. composer.lock is gitignored. CI is PHP 8.2–8.4 with Laravel 12 and PHP 8.3–8.4 with Laravel 13, prefer-lowest and prefer-stable. Pest 3 on Laravel 12, Pest 4 on Laravel 13.

Finish with composer test, composer analyse, and composer format -- --test all green. Write docs/phases/phase-5-handoff.md in the same shape as the Phase 4 handoff. Its dispatch prompt must tell the Phase 6 agent to fetch, branch from origin/main, commit, push, and open the pull request itself. Commit that file in the feat(phase-5) commit, push with git push -u origin HEAD, open a pull request to main with gh pr create, and reply with the URL.
```
