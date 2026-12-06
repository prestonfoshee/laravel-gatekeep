# Okta developer tenant

Use a free [Okta developer](https://developer.okta.com/) account. Create one connection per protocol. The Gatekeep admin UI at `/sso/admin` can store either one, or you can seed the same fields the demo seeder writes for Keycloak.

Okta's issuer and metadata URLs are public HTTPS endpoints, so the package can call them directly. You do not need the Keycloak certificate sync command.

## SAML

1. In the Okta admin console, create an app integration and choose **SAML 2.0**.
2. Set the single sign-on URL to the connection's ACS URL, `https://{host}/sso/saml/{connection}/acs`, and leave the binding on HTTP-POST.
3. Set the audience URI (SP entity ID) to the SP entity id you store on the connection. The demo uses the metadata URL, `https://{host}/sso/saml/{connection}/metadata`. The value in Okta and the value in `sp_entity_id` have to match.
4. Set the Name ID format to **EmailAddress** and the application username to **Email**.
5. Add attribute statements the generic or Okta preset can read: `email`, `firstName`, and `lastName`. Choose the **okta** attribute preset in Gatekeep for those names.
6. Finish the wizard and open the **Sign On** tab. Copy the metadata URL into the connection, or copy the entity ID, SSO URL, and X.509 certificate into `idp_entity_id`, `sso_url`, and `x509_certs`.

Assign the app to a user whose email domain is listed on the connection. JIT provisioning creates the Laravel user on the first successful login when `provisioning.jit` is true.

## OIDC

1. Create an app integration and choose **OIDC** and **Web Application**.
2. Set the sign-in redirect URI to `https://{host}/sso/oidc/{connection}/callback`.
3. Copy the client ID and client secret.
4. The issuer for the default authorization server is `https://{yourOktaDomain}/oauth2/default`. Gatekeep requires an `https://` issuer and checks it against discovery.
5. Store `issuer`, `client_id`, and `client_secret` on the connection. Leave `redirect_uri` empty to use the route above, or set it to that same callback.
6. Request the `openid`, `email`, and `profile` scopes. The generic attribute preset reads `email`, `given_name`, and `family_name` from the ID token and userinfo.

PKCE is on by default. Okta web apps accept the S256 challenge together with the client secret.

Assign the app to a person in the same email domain as the connection's `allowed_domains` when that list is set.
