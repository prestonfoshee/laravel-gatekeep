# Keycloak

The repository demo is the supported local Keycloak setup. It is a Laravel Breeze app with two seeded tenants. The core package does not start Keycloak by itself.

| Host | Tenant | Protocol | User |
| --- | --- | --- | --- |
| `https://acme.test:8443` | `acme` | SAML | `ada` / `password` |
| `https://globex.test:8443` | `globex` | OIDC | `grace` / `password` |

Keycloak admin is `admin` / `admin` at `https://keycloak.test:8443`. Those passwords and `demo/certs/dev.crt` are for this local demo only.

Add the hosts, then start the stack from the repository root:

```text
127.0.0.1 acme.test globex.test keycloak.test
```

```bash
docker compose up --build
```

Compose runs Postgres 16, Keycloak 26 (`start-dev --import-realm`), the demo app, and nginx on port `8443`. Nginx terminates TLS for `acme.test`, `globex.test`, and `keycloak.test`. Open `https://acme.test:8443/login` or `https://globex.test:8443/login` and choose **Continue with SSO**. Both tenants share one realm, so that link asks Keycloak to sign in again instead of reusing the other tenant's session.

The realm file is `demo/keycloak/realm.json`. Acme's entity id, assertion consumer URL, and Globex's redirect URI are fixed in that file and in `demo/app/Support/DemoTenants.php`. The connection ids are Crockford ULIDs: `01JGKACME00000000000000001` and `01JGKGBX000000000000000001`.

OIDC discovery and the SAML issuer are `https://keycloak.test:8443/realms/gatekeep`. The OIDC client id is `globex` and the demo secret is `globex-demo-secret`. On startup the app copies Keycloak's SAML signing certificate onto the Acme connection. It checks discovery from inside the compose network and does not import metadata through `MetadataImporter`, because that guard blocks private addresses.

`docker compose down -v` drops Postgres. The next start seeds both tenants again. The browser test is `cd demo && npm ci && npx playwright install chromium && npm run e2e`.

Okta and Entra are not started by this stack. Use the [Okta](/guide/okta) and [Entra](/guide/entra) guides for those tenants. The same connection fields apply. Only the issuer, endpoints, and certificates change.
