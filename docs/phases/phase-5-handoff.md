# Phase 5 handoff

Phase 5 is on `cursor/phase-5-oidc`, branched from `origin/main` at `a619bae` (merge of pull request #4). The implementation commit is `feat(phase-5): add the OIDC driver with PKCE and cached JWKS`. `origin/main` does not contain this branch until that pull request merges.

## Read first

1. This file.
2. `docs/SPEC.md` Phase 6.
3. `src/Resolvers/ChainResolver.php`, `src/Http/Controllers/DiscoverController.php`, `routes/gatekeep.php`, and `src/GatekeepServiceProvider.php`.

If this note and the code disagree, trust the code.

## What Phase 5 shipped

- `OidcDriver` implements `ProtocolDriver`. `DriverManager` resolves `oidc` to it. `metadata()` returns null.
- Login is authorization-code with PKCE (`S256`) when `gatekeep.oidc.use_pkce` is not `false`. The authorize redirect sends `state`, `nonce`, and the configured scopes (`openid` is always included). `force_authn` sends `prompt=login`. State, nonce, and the code verifier live in the session under `OidcSession` and are pulled once on callback.
- Discovery is `{issuer}/.well-known/openid-configuration` through Laravel `Http`. The discovery `issuer` must match the configured issuer, ignoring one trailing slash. Token, JWKS, and userinfo URLs must be public `https` URLs. Private and reserved IP literals are rejected without a DNS lookup, so tests stay on `Http::fake`.
- The token request is `application/x-www-form-urlencoded` and includes the code verifier. ID tokens are compact JWS verified with `web-token/jwt-library` ^4.3 against a JWKS cached for `gatekeep.oidc.jwks_cache_seconds` (3600). An unknown `kid` refreshes that cache once and then fails. `alg=none`, every `HS*` algorithm, and symmetric `oct` keys are rejected. `iss`, `aud` (string or array; multiple audiences need `azp`), `exp` / `nbf` with `gatekeep.oidc.clock_skew_seconds` (120), and `nonce` are checked after the signature. A `jti`, when present, is claimed in `ReplayGuard`.
- Userinfo is merged over the ID token claims. `sub` must match and stays the ID token subject. `ConfigurableAttributeMapper` maps the merged claims, so the Google and generic presets already read `email`, `given_name`, `family_name`, and `groups`. The mapped email is required.
- `ConnectionConfigValidator` checks SAML (`idp_entity_id`, `sso_url`, `x509_certs`) and OIDC (`issuer` https, `client_id`, `client_secret`) and throws `ValidationException`. The driver turns an invalid OIDC config into `SsoException` and does not fetch.
- `OidcCallbackController` is the new callback. It provisions, logs in, regenerates the session, and dispatches `SsoLoginAttempting`, `SsoLoginSucceeded`, and `SsoLoginFailed`. Payloads are still the connection id, subject, and error code. `AssertionConsumerServiceController` was not changed.
- `LoginController` asks `DriverManager` for the connection's protocol. It was hard-wired to `SamlDriver`, so an OIDC connection could not start. `DiscoverController` returns any enabled connection for the tenant. The protocol enum only has `saml` and `oidc`, so a filter that listed both was always true.

## Already done that Phase 6 must keep

Do not change `DefaultUserProvisioner`, `ConfigurableAttributeMapper`, `AssertionConsumerServiceController`, `CsrfExemption`, or the `defined()` check around `ValidationError::MISSING_DESTINATION`. OIDC login already goes through the provisioner and the attribute mapper.

`web-token/jwt-library` ^4.3 is the OIDC dependency. `facile-it/php-openid-client` 1.1.1 is current but speaks PSR-18, which `Http::fake` does not intercept. `jumbojett/openid-connect-php` 1.0.2 (2024) uses curl. Signature checks stay in `IdTokenValidator`. Network calls stay on Laravel `Http`.

`Http::fake()` appends stubs. A later fake does not replace an earlier catch-all. OIDC tests swap a new HTTP factory in `fakeOidc()` before each stub.

## Where Phase 6 plugs in

| Piece | Current state |
| --- | --- |
| `TenantResolver` | `EmailDomainResolver`, `SubdomainResolver`, and `ChainResolver` only. No stancl resolver. |
| Login form | `/sso/discover` and `/sso/{connection}/login` exist. There is no Blade component, discovery form, or `Gatekeep::routes()` helper. |
| `RedirectIfSsoRequired` | Does not exist. Password login is not redirected. |
| OIDC callback | `GET /sso/oidc/{connection}/callback`, throttled as `gatekeep-oidc` with `rate_limits.acs_per_minute`. It is a GET, so it is not CSRF-exempt. |

## Compatibility traps

- `composer.lock` is gitignored. CI resolves dependencies itself. The matrix is PHP 8.2–8.4 with Laravel 12, and PHP 8.3–8.4 with Laravel 13, each at prefer-lowest and prefer-stable. `composer analyse` is PHPStan level max with `--memory-limit=512M`. Pest 3 covers Laravel 12. Laravel 13 uses Pest 4.
- `web-token/jwt-library` 4.0.0 requires PHP 8.3. The constraint is `^4.3` so PHP 8.2 resolves a 4.3 release (`php >= 8.2`). Do not widen it back to `^4.0`.
- Laravel 12 has no `Illuminate\Foundation\Http\Middleware\PreventRequestForgery`. `Gatekeep\Http\CsrfExemption` exempts `ValidateCsrfToken` on Laravel 12 and `PreventRequestForgery` on Laravel 13. Keep using it. Do not add the OIDC callback to it.
- prefer-lowest installs `onelogin/php-saml` 4.3.1. That release has no `ValidationError::MISSING_DESTINATION`. Referencing the constant is a fatal error. `SamlErrorMapper` reads it only when `defined()`. Do the same for any constant added after 4.3.
- Do not add a dependency that `docs/SPEC.md` does not list. stancl/tenancy is a suggest and a dev dependency for tests, guarded by `class_exists`.
- The host user model configured by `gatekeep.user_model` must be an Eloquent `Authenticatable` with `email`, `first_name`, and `last_name`.

## Out of scope

The admin UI, the demo app, SCIM, single logout, and DNS TXT domain verification.

## Checks

Before the pull request:

```text
composer test
composer analyse
composer format -- --test
```

## When Phase 6 is done

Write `docs/phases/phase-6-handoff.md` in this shape, commit it in the `feat(phase-6)` commit, push the branch, and open the pull request yourself. The Phase 7 prompt must tell that agent to fetch, branch from `origin/main`, commit, push, and open the pull request itself.

## Dispatch prompt

Paste this into a new agent after the Phase 5 pull request is merged. The agent does every git operation.

```text
Implement Phase 6 only. You do every git operation yourself: fetch, branch, commit, push, and open the pull request. Do not ask me to commit, pull, push, create a branch, or merge.

The repo is /Users/prestonfoshee/dev/laravel-gatekeep. git fetch origin. Phase 6 starts from origin/main, which must already contain the feat(phase-5) commit and docs/phases/phase-5-handoff.md. If origin/main does not contain that file, stop and say the Phase 5 pull request is not merged. Do not branch from cursor/phase-5-oidc and do not push to main.

Read docs/phases/phase-5-handoff.md and docs/SPEC.md Phase 6 before editing. If the handoff and the code disagree, trust the code.

Create and switch to cursor/phase-6-tenancy from origin/main. Add the optional stancl/tenancy resolver (suggest dependency, dev dependency for tests only, guarded by class_exists) and document central versus tenant routes. Add the Blade SSO button, a JS-free discovery form, Gatekeep::routes(), and RedirectIfSsoRequired so a password login for an enforced domain redirects to SSO. Cover the acceptance tests in Testbench.

Do not change DefaultUserProvisioner, ConfigurableAttributeMapper, AssertionConsumerServiceController, CsrfExemption, or the php-saml 4.3 MISSING_DESTINATION defined() check. Leave the admin UI, the demo app, and SCIM for later phases. composer.lock is gitignored. CI is PHP 8.2–8.4 with Laravel 12 and PHP 8.3–8.4 with Laravel 13, prefer-lowest and prefer-stable. Pest 3 on Laravel 12, Pest 4 on Laravel 13. web-token/jwt-library stays at ^4.3.

Finish with composer test, composer analyse, and composer format -- --test all green. Write docs/phases/phase-6-handoff.md in the same shape as the Phase 5 handoff. Its dispatch prompt must tell the Phase 7 agent to fetch, branch from origin/main, commit, push, and open the pull request itself. Commit that file in the feat(phase-6) commit, push with git push -u origin HEAD, open a pull request to main with gh pr create, and reply with the URL.
```
