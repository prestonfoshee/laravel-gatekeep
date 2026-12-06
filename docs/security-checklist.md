# Security checklist

Each control is the matching item in Section 8 of `docs/SPEC.md`. The test name is the Pest description that exercises it. DNS TXT domain verification is a stretch goal and has no test.

## Signatures

Require a signed assertion and verify it against the configured IdP certificates. Reject an unsigned assertion.

| Case | Test |
| --- | --- |
| Unsigned assertion, and the log line is only `error_code` | `tests/Saml/SpInitiatedLoginTest.php` — `rejects an unsigned assertion and logs only the error code` |
| Wrong certificate | `tests/Saml/SpInitiatedLoginTest.php` — `rejects an assertion signed by the wrong certificate` |
| Either configured certificate during overlap | `tests/Saml/MultiCertificateLoginTest.php` — `accepts a signature from either certificate while both are configured` |
| NameID changed after signing | `tests/Saml/SpInitiatedLoginTest.php` — `rejects a name id tampered after signing` |
| XML signature wrapping | `tests/Saml/SpInitiatedLoginTest.php` — `rejects an xml signature wrapping attack` |
| Comment injected into the NameID | `tests/Saml/SpInitiatedLoginTest.php` — `rejects a comment injected into the name id` |

## Validation

Audience is the SP entity id. Destination is the ACS URL. `NotBefore` / `NotOnOrAfter` use the configured skew. Issuer is the IdP entity id. SP-initiated `InResponseTo` matches the AuthnRequest id stored in the session.

| Case | Test |
| --- | --- |
| Wrong audience | `tests/Saml/SpInitiatedLoginTest.php` — `rejects the wrong audience` |
| Wrong destination | `tests/Saml/SpInitiatedLoginTest.php` — `rejects the wrong destination` |
| Wrong issuer | `tests/Saml/SpInitiatedLoginTest.php` — `rejects the wrong issuer` |
| Not yet valid, inside skew | `tests/Saml/SpInitiatedLoginTest.php` — `accepts an assertion that is not yet valid only inside the configured skew` |
| Not yet valid, outside skew | `tests/Saml/SpInitiatedLoginTest.php` — `rejects an assertion that is not yet valid outside the configured skew` |
| Expired inside skew | `tests/Saml/SpInitiatedLoginTest.php` — `accepts an assertion that expired inside the configured skew` |
| Expired outside skew | `tests/Saml/SpInitiatedLoginTest.php` — `rejects an expired assertion` |
| `InResponseTo` mismatch | `tests/Saml/SpInitiatedLoginTest.php` — `rejects an in response to value that does not match the stored request` |
| `InResponseTo` with no stored request | `tests/Saml/IdpInitiatedLoginTest.php` — `rejects an in response to value when no request id is stored, even if idp initiated login is enabled` |

## Replay

Claim the assertion id until `NotOnOrAfter`. A second claim throws `ReplayDetected`.

| Case | Test |
| --- | --- |
| Database claim, expiry, and reclaim | `tests/Saml/ReplayGuardTest.php` — `claims a message id once in the database until it expires` |
| Cache claim | `tests/Saml/ReplayGuardTest.php` — `claims a message id once in the cache` |
| Replayed SAML assertion | `tests/Saml/SpInitiatedLoginTest.php` — `rejects a replayed assertion` |
| Replayed IdP-initiated assertion | `tests/Saml/IdpInitiatedLoginTest.php` — `rejects a replayed idp initiated assertion` |
| Replayed OIDC identifier | `tests/Oidc/OidcLoginTest.php` — `rejects a replayed id token identifier` |

## IdP-initiated login

Off by default. There is no `InResponseTo`, so acceptance depends on the per-connection flag, replay protection, and the skew window. `RelayState` is untrusted.

| Case | Test |
| --- | --- |
| Rejected while disabled | `tests/Saml/SpInitiatedLoginTest.php` — `rejects an unsolicited response while idp initiated login is disabled` |
| Accepted only when enabled | `tests/Saml/IdpInitiatedLoginTest.php` — `logs the user in from an idp initiated response when the setting is enabled` |
| Connection override | `tests/Saml/IdpInitiatedLoginTest.php` — `lets the connection allow idp initiated login when the global setting is off` and `lets the connection reject idp initiated login when the global setting is on` |
| Outside the skew window | `tests/Saml/IdpInitiatedLoginTest.php` — `rejects an idp initiated assertion outside the configured skew` |
| Untrusted `RelayState` | `tests/Saml/IdpInitiatedLoginTest.php` — `treats relay state on an idp initiated response as untrusted` |

## Open redirects

`return_to` and `RelayState` may be a relative path or an allow-listed host.

| Case | Test |
| --- | --- |
| Relative paths and allow-listed hosts | `tests/Saml/SafeRedirectTest.php` — `allows relative paths and allow listed hosts` |
| Discarded absolute URLs | `tests/Saml/SafeRedirectTest.php` — `discards open redirects` |
| Hostile `RelayState` on SP-initiated login | `tests/Saml/SpInitiatedLoginTest.php` — `sends an open redirect relay state to the configured home path` |
| Protocol-relative `RelayState` | `tests/Saml/SpInitiatedLoginTest.php` — `drops a protocol relative relay state` |
| Discovery | `tests/Saml/DiscoveryTest.php` — `drops an unsafe return path during discovery` |
| OIDC | `tests/Oidc/OidcLoginTest.php` — `drops an unsafe return path` |
| Blade components | `tests/Http/SsoComponentsTest.php` — `drops an unsafe return path from the sso button` and `omits an unsafe return path from the discovery form` |

## Secrets

`encrypted:array` for connection config. Never log raw XML, tokens, or keys. Logs get a redacted error code.

| Case | Test |
| --- | --- |
| Encrypted connection config, hidden from JSON | `tests/Models/SsoConnectionTest.php` — `stores config encrypted and keeps it out of serialized output` |
| Encrypted SP private key | `tests/Models/SpCertificateTest.php` — `encrypts the private key and hides it from array output` |
| Log and login-attempt row omit the assertion | `tests/Saml/SpInitiatedLoginTest.php` — `rejects an unsigned assertion and logs only the error code` |
| Failure event has no `SAMLResponse` | `tests/Provisioning/LoginFlowTest.php` — `dispatches a failed login without the assertion payload` |

## Account takeover

Link by `(connection, subject)`. Auto-link by email only when the domain belongs to the connection. Domain ownership is the connection's domain list. DNS TXT verification is not implemented.

| Case | Test |
| --- | --- |
| Email link when the domain belongs to the connection | `tests/Provisioning/DefaultUserProvisionerTest.php` — `links an existing user only when the email domain belongs to the connection` |
| Foreign domain is not linked | `tests/Provisioning/DefaultUserProvisionerTest.php` — `does not link a user from a foreign domain` |
| JIT refused outside `allowed_domains` | `tests/Provisioning/DefaultUserProvisionerTest.php` — `refuses to create a user outside the connection allowed domains` |
| Unknown user with JIT off | `tests/Provisioning/DefaultUserProvisionerTest.php` — `denies an unknown user when jit is off` |

## Session

`session()->regenerate()` runs after login. `discover` and `acs` are rate-limited. The OIDC callback uses the same per-minute limit as the assertion consumer.

| Case | Test |
| --- | --- |
| SAML session id changes | `tests/Provisioning/LoginFlowTest.php` — `provisions and logs in from a signed assertion` |
| OIDC session id changes | `tests/Oidc/OidcLoginTest.php` — `logs in and provisions from an authorization code` |
| Discovery rate limit | `tests/Saml/DiscoveryTest.php` — `rate limits discovery` |
| Assertion consumer rate limit | `tests/Saml/RoutesTest.php` — `rate limits the assertion consumer` |
| OIDC callback rate limit | `tests/Oidc/OidcLoginTest.php` — `rate limits the oidc callback` |

## XXE and metadata import

Fetch only over HTTPS, cap the size, disable entity loading, and block private addresses.

| Case | Test |
| --- | --- |
| XXE in an upload | `tests/Metadata/MetadataImporterTest.php` — `rejects an xxe metadata document` |
| XXE in a downloaded document | `tests/Metadata/MetadataImporterTest.php` — `rejects an xxe document downloaded from a metadata url` |
| Doctype on a SAML response | `tests/Saml/SpInitiatedLoginTest.php` — `rejects a doctype so an external entity cannot be loaded` |
| URL is not public HTTPS | `tests/Metadata/MetadataImporterTest.php` — `rejects metadata urls that are not public https addresses` |
| Hostname resolves to a blocked address | `tests/Metadata/MetadataImporterTest.php` — `rejects a hostname that resolves to a blocked address` |
| Redirect onto a blocked address | `tests/Metadata/MetadataImporterTest.php` — `does not follow a redirect onto a blocked address` |
| Larger than the cap | `tests/Metadata/MetadataImporterTest.php` — `rejects metadata larger than the configured cap` |

## OIDC

`state`, `nonce`, and PKCE. Validate `iss`, `aud`, `exp`, and the signature with cached JWKS. Reject `alg=none` and `HS*`.

| Case | Test |
| --- | --- |
| `state`, `nonce`, and PKCE `S256` on the authorization redirect | `tests/Oidc/OidcLoginTest.php` — `logs in and provisions from an authorization code` |
| State mismatch | `tests/Oidc/OidcLoginTest.php` — `rejects a callback state that does not match the session` |
| Nonce mismatch | `tests/Oidc/OidcLoginTest.php` — `rejects a nonce that does not match the session` |
| Wrong `iss` | `tests/Oidc/OidcLoginTest.php` — `rejects an id token from the wrong issuer` |
| Wrong `aud` | `tests/Oidc/OidcLoginTest.php` — `rejects an id token for the wrong audience` |
| Expired | `tests/Oidc/OidcLoginTest.php` — `rejects an expired id token` |
| `alg=none` | `tests/Oidc/OidcLoginTest.php` — `rejects an unsigned id token` |
| HMAC | `tests/Oidc/OidcLoginTest.php` — `rejects an hmac id token` |
| Unknown `kid` refreshes JWKS once, then fails | `tests/Oidc/OidcLoginTest.php` — `refreshes jwks once when the key id is unknown and then fails` |
| Issuer is not HTTPS | `tests/Oidc/OidcLoginTest.php` — `does not fetch an issuer that is not https` |
| Private authorization endpoint | `tests/Oidc/OidcLoginTest.php` — `does not redirect to a private authorization endpoint` |
| Discovery issuer mismatch | `tests/Oidc/OidcLoginTest.php` — `rejects a discovery document for a different issuer` |
| Connection config requires an `https://` issuer and a client secret | `tests/Validation/ConnectionConfigValidatorTest.php` — `rejects an oidc issuer that is not https` and `rejects an oidc config without a client secret` |

`ConnectionConfigValidator` and `IdTokenValidator` are the classes `composer test:mutate` mutates.
