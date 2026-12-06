# Microsoft Entra free tenant

A free Microsoft Entra ID tenant is enough. You do not need a paid P1/P2 license for a single SAML enterprise application or an OIDC app registration. Create the tenant from the Azure portal, then add a user whose email domain you will put on the Gatekeep connection.

Entra's issuer and metadata URLs are public HTTPS endpoints. Import them from the admin UI or copy the fields into the connection. The Keycloak sync command is only for this demo's local realm.

## SAML

1. In **Enterprise applications**, create an application and choose **Integrate any other application you don't find in the gallery (Non-gallery)**.
2. Open **Single sign-on** and choose **SAML**.
3. Set the identifier (entity ID) to the connection's `sp_entity_id`. The demo uses `https://{host}/sso/saml/{connection}/metadata`.
4. Set the reply URL to `https://{host}/sso/saml/{connection}/acs`.
5. Set the Name ID format to **Email address** and the source attribute to `user.mail`.
6. The **entra** attribute preset reads the default claim URIs:
   - `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`
   - `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname`
   - `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname`
7. Download the federation metadata XML or copy the Login URL, Microsoft Entra Identifier, and the certificate. Those are `sso_url`, `idp_entity_id`, and `x509_certs`. A metadata URL import works when the URL is public HTTPS.

Assign the enterprise app to the user. The user's email domain has to be allowed when the connection sets `provisioning.allowed_domains`.

## OIDC

1. In **App registrations**, register an application. Choose **Web** as the platform.
2. Set the redirect URI to `https://{host}/sso/oidc/{connection}/callback`.
3. Create a client secret and store it as `client_secret`. The application (client) ID is `client_id`.
4. The issuer is `https://login.microsoftonline.com/{tenant-id}/v2.0`. Gatekeep checks that value against `https://login.microsoftonline.com/{tenant-id}/v2.0/.well-known/openid-configuration`.
5. Under **Token configuration**, add the optional ID token claims `email`, `given_name`, and `family_name`. The generic attribute preset reads those names. The **entra** preset is for the SAML claim URIs above, not for these OIDC claims.
6. Grant admin consent for `openid`, `email`, and `profile` on the Microsoft Graph delegated permissions.

PKCE is on by default. A confidential client still sends the client secret on the token request.

The user's mail domain has to match the connection domains before an existing account is linked. JIT can create the account when `provisioning.jit` is true and the domain is allowed.
