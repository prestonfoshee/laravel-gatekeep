# Okta

Use an Okta developer account and one Gatekeep connection per protocol. Okta's issuer and metadata URLs are public HTTPS, so Gatekeep can import them directly.

## SAML

1. Create an app integration and choose **SAML 2.0**.
2. Set the single sign-on URL to `https://{host}/sso/saml/{connection}/acs` and leave the binding on HTTP-POST.
3. Set the audience URI to the connection's service-provider entity id. When `sp_entity_id` is omitted, that value is the metadata URL, `https://{host}/sso/saml/{connection}/metadata`.
4. Set the Name ID format to **EmailAddress** and the application username to **Email**.
5. Add attribute statements `email`, `firstName`, and `lastName`. Store `'preset' => 'okta'` in `attribute_map`. That preset also reads `login` as an email fallback and `groups` or `Group` as groups.
6. On the **Sign On** tab, copy the metadata URL into `metadata_url`, or copy the entity id, SSO URL, and X.509 certificate into `idp_entity_id`, `sso_url`, and `x509_certs`.

Assign the app to a user whose email domain is listed on the connection. With `provisioning.jit` left at `true`, the first successful login creates the Laravel user.

IdP-initiated login stays off unless the connection sets `allow_idp_initiated` to boolean `true`.

## OIDC

1. Create an app integration and choose **OIDC** and **Web Application**.
2. Set the sign-in redirect URI to `https://{host}/sso/oidc/{connection}/callback`.
3. Copy the client id and client secret.
4. The issuer for the default authorization server is `https://{yourOktaDomain}/oauth2/default`. Gatekeep requires `https://` and checks that value against discovery.
5. Store `issuer`, `client_id`, and `client_secret`. Leave `redirect_uri` empty to use the callback route above.
6. The default scopes are `openid`, `email`, and `profile`. The generic preset reads `email`, `given_name`, and `family_name` from the ID token and userinfo. Use the generic preset for OIDC claims. The `okta` preset is the SAML attribute names above.

PKCE (`S256`) is sent with the client secret. Assign the app to a person in an allowed email domain.
