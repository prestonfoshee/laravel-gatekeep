# Gatekeep demo

A Laravel Breeze (React) app with two tenants and a local Keycloak:

| Host | Tenant | Protocol | User |
| --- | --- | --- | --- |
| `https://acme.test:8443` | `acme` | SAML | `ada` / `password` |
| `https://globex.test:8443` | `globex` | OIDC | `grace` / `password` |

Keycloak admin is `admin` / `admin` at `https://keycloak.test:8443`. These passwords and the TLS key in `certs/` are for this local demo only.

The app requires `prestonfoshee/laravel-gatekeep` and `prestonfoshee/laravel-gatekeep-admin` as path repositories. Inertia, React, and Vite stay in this app and in the admin package. They are not added to the core package.

## Run it

Add the hosts once:

```text
127.0.0.1 acme.test globex.test keycloak.test
```

From the repository root:

```bash
docker compose up --build
```

The first build installs PHP dependencies and the Vite assets. Keycloak then imports `keycloak/realm.json`. When the app is healthy, open `https://acme.test:8443/login` or `https://globex.test:8443/login` and choose **Continue with SSO**. Both tenants share one Keycloak, so that button asks Keycloak to sign in again instead of reusing the other tenant's session. Accept the local certificate warning, or trust `certs/dev.crt`. The certificate covers `acme.test`, `globex.test`, and `keycloak.test`.

`docker compose down -v` drops the Postgres volume. The next start seeds the connections again.

## What the browser is doing

Acme's service-provider entity id and assertion consumer URL are fixed in `app/Support/DemoTenants.php` and in the Keycloak client, because the realm is imported from a file. Globex's OIDC redirect URI is fixed the same way. The session cookie is `SameSite=None` and `Secure`, so the cross-site SAML POST still carries the AuthnRequest id.

On startup the app reads Keycloak's SAML descriptor at `http://keycloak:8080` and stores the signing certificate on the Acme connection. It also checks that OpenID discovery advertises `https://keycloak.test:8443/realms/gatekeep`.

## Browser test

With the stack running and the hosts installed:

```bash
cd demo
npm ci
npx playwright install chromium
npm run e2e
```

GitHub Actions runs the same login against `docker compose` in `.github/workflows/e2e.yml`.

## Other providers

Keycloak is the only identity provider this stack starts. The same connection shape is documented for a free Okta developer tenant and a free Microsoft Entra tenant:

- [Okta](docs/okta.md)
- [Entra](docs/entra.md)

The optional admin UI is mounted at `/sso/admin` after you are signed in.
