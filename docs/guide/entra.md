# Microsoft Entra

A free Entra ID tenant is enough for one SAML enterprise application or one OIDC app registration. Entra's issuer and metadata URLs are public HTTPS, so Gatekeep can import them.

## SAML

1. In **Enterprise applications**, create an application and choose **Integrate any other application you don't find in the gallery (Non-gallery)**.
2. Open **Single sign-on** and choose **SAML**.
3. Set the identifier (entity ID) to the connection's service-provider entity id. The default is `https://{host}/sso/saml/{connection}/metadata`.
4. Set the reply URL to `https://{host}/sso/saml/{connection}/acs`.
5. Set the Name ID format to **Email address** and the source attribute to `user.mail`.
6. Store `'preset' => 'entra'` in `attribute_map`. That preset reads:
   - `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`
   - `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` as an email fallback
   - `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname`
   - `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname`
   - `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`
7. Download the federation metadata XML, or copy the Login URL, Microsoft Entra Identifier, and certificate into `sso_url`, `idp_entity_id`, and `x509_certs`. A metadata URL import has to be public HTTPS.

Assign the enterprise application to the user. The mail domain has to be on the connection before an existing account is linked. JIT creates the account when `provisioning.jit` is `true` and the domain is allowed.

## OIDC

1. In **App registrations**, register an application and choose **Web**.
2. Set the redirect URI to `https://{host}/sso/oidc/{connection}/callback`.
3. Create a client secret. The application (client) ID is `client_id`.
4. The issuer is `https://login.microsoftonline.com/{tenant-id}/v2.0`. Gatekeep checks it against `{issuer}/.well-known/openid-configuration`.
5. Under **Token configuration**, add the optional ID token claims `email`, `given_name`, and `family_name`. Use the generic attribute preset for those names. The `entra` preset is the SAML claim URIs above, not these OIDC claims.
6. Grant admin consent for `openid`, `email`, and `profile`.

PKCE stays on. A confidential client still sends the client secret on the token request.
