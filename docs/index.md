---
layout: home

hero:
  name: Gatekeep
  text: Self-hosted enterprise SSO for Laravel
  tagline: SAML 2.0 and OpenID Connect for each tenant, without a hosted SSO vendor.
  actions:
    - theme: brand
      text: Quick start
      link: /guide/quick-start
    - theme: alt
      text: Install
      link: /guide/install

features:
  - title: SAML and OIDC
    details: SP-initiated SAML, IdP-initiated SAML off by default, and OIDC with PKCE, state, nonce, and cached JWKS. Both protocols use the same login and provisioning path.
  - title: One connection per tenant
    details: Resolve a tenant from the email domain, a subdomain, stancl/tenancy, or your own resolver. Each connection keeps its own IdP certificates and encrypted config.
  - title: Just-in-time users
    details: The first login can create a user. Later logins update names. An existing user is linked by email only when that domain belongs to the connection.
  - title: Local Keycloak demo
    details: docker compose starts Postgres, Keycloak, and two tenants. Acme signs in with SAML. Globex signs in with OIDC.
---
