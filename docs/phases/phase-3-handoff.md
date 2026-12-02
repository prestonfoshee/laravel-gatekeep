# Phase 3 handoff

Phase 3 is on `main`. Pull request #3 merged as `e4553cc` (`Merge pull request #3 from prestonfoshee/cursor/phase-3-idp-metadata`). The implementation commit is `3a786a5` (`feat(phase-3): add IdP-initiated SAML, metadata import, and certificate rotation`). CI on that commit was green: PHPStan, Pint, and the PHP 8.2–8.4 / Laravel 12–13 matrix at prefer-lowest and prefer-stable.

This file was not part of the Phase 3 pull request. It is committed on `cursor/phase-4-jit`, which starts from `origin/main` at `e4553cc`. Do not commit it onto `cursor/phase-3-idp-metadata`, and do not push to `main`.

## Read first

1. This file.
2. `docs/SPEC.md` Phase 4 and Section 8 (account takeover and session).
3. The files named under "Where Phase 4 plugs in" below.

If this note and the code disagree, trust the code.

## What Phase 3 shipped

- IdP-initiated SAML stays off unless `gatekeep.saml.allow_idp_initiated` is `true` or the connection's encrypted `config.allow_idp_initiated` is a boolean `true`. Any other override is ignored and the global flag is used. A response with no stored AuthnRequest id is accepted only when it omits `InResponseTo`. A response that carries `InResponseTo`, including the existing `_unsolicited` fixture, stays `in_response_to_mismatch`.
- `MetadataImporter` parses an XML upload or fetches an HTTPS URL through Laravel's HTTP client. `MetadataUrlGuard` rejects private, loopback, and link-local addresses, including redirects onto them. Bodies are capped at `gatekeep.metadata.max_bytes` (256 KiB). A DOCTYPE is refused. Fixtures: `tests/fixtures/okta-metadata.xml`, `tests/fixtures/entra-metadata.xml`, `tests/fixtures/xxe-metadata.xml`.
- `gatekeep:refresh-metadata` runs on the `gatekeep.metadata_refresh` schedule for SAML connections that have a `metadata_url`. It dispatches `IdpMetadataRefreshed`, and `IdpCertificateChanged` when the certificate set changes.
- Either certificate in `config.x509_certs` can sign a login. `SamlSettingsFactory` publishes all of them on `idp.x509certMulti.signing` and the first on `idp.x509cert`.
- `gatekeep:sp-cert:generate`, `promote`, and `retire` move a service-provider certificate through `next` → `active` → `retiring` → `retired`. A null `sso_connection_id` is the global certificate. The connection's active certificate wins over the global one. SP metadata publishes the active certificate and, when present, the next one. Signing uses the active private key. The private key stays on the encrypted cast and is hidden from array and JSON output.

## Already done that Phase 4 must keep

`AssertionConsumerServiceController` already calls `UserProvisioner::provision()`, then `Auth::guard()->login()`, then `session()->regenerate()`, then redirects through `SafeRedirect` (stored return path, then RelayState, then `gatekeep.home`). A `ProvisioningDenied` thrown from the provisioner is already an `SsoException` with error code `provisioning_denied`. The ACS catch writes a failed `LoginAttempt` and does not log the assertion.

SAML protocol tests bind `tests/Support/RecordingProvisioner.php`, which stores the `SsoUser` and creates a `Gatekeep\Tests\Fixtures\User` with only an email. Keep that binding in those tests. Add new tests for the real provisioner. Do not make the SAML signature, replay, or redirect tests depend on JIT.

`SsoIdentity`, `attribute_map`, and `provisioning` already exist on the Phase 1 schema. `AttributeMapper` and `UserProvisioner` exist as contracts. `MappedAttributes` exists. `config/gatekeep.php` names `Gatekeep\Provisioning\DefaultUserProvisioner`, and that class does not exist yet. Resolving `UserProvisioner` without a test double throws `ProvisioningDenied` because `GatekeepServiceProvider` checks `class_exists`. `DefaultUserProvisioner::class` in `tests/ConfigTest.php` is only a class-name string, so that test passes while the class is missing.

`SamlDriver::userFrom()` builds `SsoUser` itself. It copies NameID to `id`, picks an email from `email` / `mail` / `Email` or falls back to NameID, picks a few first- and last-name keys, sets `groups` to `[]`, and stores OneLogin's attribute array on `raw`. No preset map runs. No event other than the two metadata events exists. `Gatekeep` only has `extend()` and `driver()`.

The test user table (`tests/database/migrations/2026_01_01_000001_create_users_table.php`) has `id`, `email`, and timestamps. The "second login updates names" case needs name columns on that fixture. That fixture is the host user stand-in. Do not add a package users migration.

## Where Phase 4 plugs in

| Piece | Current state |
| --- | --- |
| `src/Contracts/AttributeMapper.php` | Unbound. Implement `ConfigurableAttributeMapper` with presets `okta`, `entra` (schemas.xmlsoap.org claim URIs), `google`, and `generic`. A connection `attribute_map` overrides the preset. |
| `src/Saml/SamlDriver.php` `userFrom()` | Replace the hardcoded name list with the mapper. Keep NameID as the subject. Keep `raw` for the provisioner, and do not log it. |
| `src/Contracts/UserProvisioner.php` | Implement `DefaultUserProvisioner`: find `SsoIdentity` for `(connection, subject)`, else link an existing user by email only when that email's domain is one of the connection's domains, else create a user when JIT is on. Update names on later logins when `update_on_login` is on. JIT off and no identity → `ProvisioningDenied`. |
| `src/Gatekeep.php` | Add `mapGroupsUsing(Closure)`. The provisioner calls it with the mapped groups. No closure means groups are ignored. |
| `HasSsoIdentities` | New trait for the host user model. Use it on `Gatekeep\Tests\Fixtures\User`. |
| Events | Add `SsoLoginAttempting`, `SsoLoginSucceeded`, `SsoLoginFailed`, `SsoUserProvisioned`, `SsoUserUpdated`. Payloads carry the connection id, subject, and error code. They do not carry the raw assertion, `SsoUser::raw`, tokens, or keys. |
| Login | Keep the existing guard login, session regeneration, and `SafeRedirect` destination. Dispatch the login events around that path. |

Linking rule, from Section 8: identity is `(connection, subject)`, not email. A user whose email domain is not on the connection is never linked. Domain verification by DNS TXT is a stretch goal and is out of scope.

Config keys that already exist and should be honored: `gatekeep.provisioning.jit`, `gatekeep.provisioning.update_on_login`, `gatekeep.provisioning.provisioner`, `gatekeep.user_model`, `gatekeep.guard`, and the connection `provisioning` JSON (`jit`, `update_on_login`, `allowed_domains`). A per-connection value overrides the global one when it is present.

## Compatibility traps

- `composer.lock` is gitignored. CI resolves dependencies itself. The matrix is PHP 8.2–8.4 with Laravel 12, and PHP 8.3–8.4 with Laravel 13, each at prefer-lowest and prefer-stable. `composer analyse` is PHPStan level max with `--memory-limit=512M`. Pest 3 covers Laravel 12. Laravel 13 uses Pest 4.
- Laravel 12 has no `Illuminate\Foundation\Http\Middleware\PreventRequestForgery`. `Gatekeep\Http\CsrfExemption` exempts `ValidateCsrfToken` on Laravel 12 and `PreventRequestForgery` on Laravel 13. Keep using it.
- prefer-lowest installs `onelogin/php-saml` 4.3.1. That release has no `ValidationError::MISSING_DESTINATION`. Referencing the constant is a fatal error. `SamlErrorMapper` reads it only when `defined()`. Do the same for any constant added after 4.3.
- OneLogin's own clock drift is a hardcoded 180 seconds. The driver re-checks `NotBefore` and `NotOnOrAfter` with `gatekeep.saml.clock_skew_seconds` (120). Leave that alone.
- Do not add a dependency that `docs/SPEC.md` does not list.

## Out of scope

OIDC (`Phase 5`), stancl/tenancy and the login form (`Phase 6`), the admin UI, the demo app, SCIM, single logout, and DNS TXT domain verification.

## Checks

Before the pull request:

```text
composer test
composer analyse
composer format -- --test
```

## When Phase 4 is done

Write `docs/phases/phase-4-handoff.md` in this shape, then commit it with the phase, push the branch, and open the pull request yourself: status and commit, what shipped, what the next phase must keep, where Phase 5 plugs in, traps, and a dispatch prompt. Phase 5's acceptance bar is an OIDC driver behind `ProtocolDriver` with no changes to the controller or the provisioner. The Phase 5 prompt must tell that agent to do the fetch, branch, commit, push, and pull request itself.

## Dispatch prompt

Paste this into a new agent. The working tree is this repo, on `cursor/phase-3-idp-metadata`, with `docs/phases/phase-3-handoff.md` still untracked. The agent does every git operation.

```text
Implement Phase 4 only. You do every git operation yourself: fetch, branch, commit, push, and open the pull request. Do not ask me to commit, pull, push, or create a branch.

The repo is /Users/prestonfoshee/dev/laravel-gatekeep. You are on cursor/phase-3-idp-metadata. origin/main is e4553cc, the merge of pull request #3, and it contains 3a786a5. docs/phases/phase-3-handoff.md is untracked and is not on main. Read that file and docs/SPEC.md (Phase 4 and Section 8) before editing. If the handoff and the code disagree, trust the code.

git fetch origin. Confirm origin/main contains 3a786a5. Create and switch to cursor/phase-4-jit from origin/main. Leave the untracked handoff in the working tree. Do not commit it on cursor/phase-3-idp-metadata. Do not push to main. If the checkout would overwrite the handoff, stop.

On cursor/phase-4-jit, commit the handoff first: docs: add the Phase 3 handoff. Then implement Phase 4. When it is done, commit feat(phase-4): …, including docs/phases/phase-4-handoff.md. Push with git push -u origin HEAD and open a pull request to main with gh pr create. Report the pull request URL.

Phase 4 is JIT provisioning, attribute mapping, and login events:

- ConfigurableAttributeMapper with presets okta, entra (schemas.xmlsoap.org claim URIs), google, and generic. A connection attribute_map overrides the preset.
- Use the mapper from SamlDriver::userFrom(). Keep NameID as the subject, keep raw attributes on SsoUser, and do not log them. Groups are empty today; the mapper fills them.
- DefaultUserProvisioner, which config/gatekeep.php already names and which does not exist yet. Find by SsoIdentity (connection, subject), else link an existing user by email only when the email domain is on the connection, else create when JIT is on. Update names on later logins when update_on_login is on. JIT off and no identity throws ProvisioningDenied. A foreign domain is never linked. Honor gatekeep.provisioning.* and the connection provisioning JSON. Per-connection values override the globals when present.
- HasSsoIdentities trait, used by Gatekeep\Tests\Fixtures\User. The test users table only has id, email, and timestamps; extend that fixture for name updates. Do not add a package users migration.
- Gatekeep::mapGroupsUsing(Closure). No callback means groups are ignored.
- Events SsoLoginAttempting, SsoLoginSucceeded, SsoLoginFailed, SsoUserProvisioned, and SsoUserUpdated. Payloads must not include the raw assertion, SsoUser::raw, tokens, or keys.

The ACS already calls the provisioner, Auth::guard()->login(), session()->regenerate(), and SafeRedirect. Keep that path. Dispatch the login events around it. ProvisioningDenied is already an SsoException (provisioning_denied) and already becomes a failed LoginAttempt.

Keep tests/Support/RecordingProvisioner bound in the existing SAML protocol tests. Cover the real provisioner, each attribute preset, event payloads, and a custom provisioner class from config in new tests. No network calls.

Leave OIDC, tenancy, the login form, and the admin UI for later phases. Leave CsrfExemption and the php-saml 4.3 MISSING_DESTINATION defined() check alone. composer.lock is gitignored. CI is PHP 8.2–8.4 with Laravel 12 and PHP 8.3–8.4 with Laravel 13, prefer-lowest and prefer-stable. Pest 3 on Laravel 12, Pest 4 on Laravel 13.

Finish with composer test, composer analyse, and composer format -- --test all green. Write docs/phases/phase-4-handoff.md in the same shape as the Phase 3 handoff. Its dispatch prompt must tell the Phase 5 agent to fetch, branch from origin/main, commit, push, and open the pull request itself. Commit that file in the feat(phase-4) commit, push the branch, open the pull request, and reply with the URL.
```
