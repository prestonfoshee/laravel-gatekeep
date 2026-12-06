# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes, once `v1.0.0` is tagged |
| `main` | Security fixes land here until that tag exists, and on `main` after it |

## Reporting a vulnerability

Report undisclosed vulnerabilities through [GitHub private vulnerability reporting](https://github.com/prestonfoshee/laravel-gatekeep/security/advisories/new). Do not open a public issue for an undisclosed vulnerability.

Include the affected version or commit, a minimal reproduction that does not require a live identity provider, and the impact.

A report is acknowledged on that advisory. The fix is released, or committed on `main` when no tag exists yet, before the details are published. Please give that release time to ship before posting a public write-up.

## What to report

A vulnerability is a bypass of a control in Section 8 of `docs/SPEC.md`: signature checks, assertion or token validation, replay, open redirects, secret logging, account linking, session fixation, XXE, SSRF during metadata import, or the OIDC `state` / `nonce` / PKCE / JWKS checks.

Gatekeep must not log SAML assertions, tokens, private keys, or other secrets. A path that records those values is a vulnerability.

The test that covers each Section 8 control is listed in [docs/security-checklist.md](docs/security-checklist.md).
