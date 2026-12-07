# Security model

Gatekeep treats the identity provider as the source of authentication and the connection row as the source of trust. A login is accepted only when the protocol checks pass, the assertion or token has not been replayed, and the resulting user is linked by the connection's subject. The test that covers each control is listed in the [security checklist](/security-checklist).

## SAML

A response needs a signed assertion. The signature is checked against the connection's `x509_certs`. Any one configured certificate can validate, which is how an overlapping certificate rotation avoids failed logins. Unsigned assertions, the wrong certificate, a NameID changed after signing, XML signature wrapping, and a comment injected into the NameID are rejected.

Audience must be the service-provider entity id. Destination must be the assertion consumer URL. Issuer must be `idp_entity_id`. `NotBefore` and `NotOnOrAfter` honor `gatekeep.saml.clock_skew_seconds` (120 seconds by default). SP-initiated login stores the AuthnRequest id in the session and requires `InResponseTo` to match it.

IdP-initiated login is off unless `gatekeep.saml.allow_idp_initiated` is `true` or the connection sets `allow_idp_initiated` to boolean `true`. An unsolicited response has no `InResponseTo`, so it depends on that flag, the clock skew, and replay protection. `RelayState` is untrusted. `return_to` and `RelayState` may be a relative path or an `http`/`https` URL whose host is `APP_URL` or `gatekeep.redirect.allowed_hosts`. Anything else is dropped, including protocol-relative URLs.

## Replay, session, and secrets

`ReplayGuard` claims the assertion id, or the OIDC token identifier, until it expires. A second claim throws `ReplayDetected`. The default store is the database. `gatekeep.replay.store` may be `cache`. `gatekeep:prune` deletes expired rows hourly.

After a successful login the session id is regenerated. `POST /sso/discover` is limited to 10 requests a minute per IP. The assertion consumer and the OIDC callback are limited to 30. The assertion consumer is the only SSO route exempt from CSRF, because the identity provider posts to it from another site. The OIDC callback is a GET and stays on the CSRF middleware.

`sso_connections.config` uses the `encrypted:array` cast. Service-provider private keys use the `encrypted` cast. Both are hidden from array and JSON output. Failed logins write `error_code` to the `sso_login_attempts` row and to the log. The raw XML, the ID token, and the private key are not logged.

## Account linking

Users are found by `(connection, subject)` in `sso_identities`. Email is a fallback only when the address's domain is one of the connection's domains, or is listed in `provisioning.allowed_domains` when that list is set. A foreign domain is never linked and is not used to create a user. JIT is on by default. Turning `provisioning.jit` off makes an unknown subject `ProvisioningDenied`. DNS TXT proof of domain ownership is not part of this release.

## Metadata import

`MetadataImporter` accepts an XML upload or an HTTPS URL. The URL cannot include userinfo, must resolve to a public address, and is refused when any resolved address is loopback, private, or link-local (including `169.254.169.254`). Redirects are followed only while they stay on the same kind of URL, and only for a few hops. Documents larger than `gatekeep.metadata.max_bytes` (256 KiB) are refused. XML is parsed with entity loading disabled, so an external entity in the metadata is rejected. The same doctype rejection applies to a SAML response.

## OIDC

The authorization redirect sends `state`, `nonce`, and a PKCE `S256` challenge. The callback rejects a state or nonce that does not match the session. The ID token signature is checked with a cached JWKS. Allowed algorithms are `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, `PS256`, `PS384`, and `PS512`. `none` and `HS*` are rejected before a key is selected. `iss`, `aud`, `exp`, `nbf`, and a non-empty `sub` are checked. A second audience requires `azp` to be this client. An unknown `kid` refreshes JWKS once and then fails. Discovery and the authorization endpoint have to be public HTTPS. The issuer in the discovery document has to match the connection.

## What this release does not do

SAML single logout, OIDC logout, SCIM, and DNS TXT domain verification are stretch goals. They are not registered routes and they are not security checks you can turn on.
