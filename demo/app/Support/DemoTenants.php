<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Fixed ids and URLs shared by the seeder and demo/keycloak/realm.json.
 *
 * The Keycloak clients are imported from that file, so these values cannot
 * follow the request host. Local and CI both use port 8443.
 */
final class DemoTenants
{
    public const ACME_CONNECTION_ID = '01JGKACME00000000000000001';

    public const GLOBEX_CONNECTION_ID = '01JGKGBX000000000000000001';

    public const KEYCLOAK_ISSUER = 'https://keycloak.test:8443/realms/gatekeep';

    public const SAML_SSO_URL = 'https://keycloak.test:8443/realms/gatekeep/protocol/saml';

    public const OIDC_CLIENT_ID = 'globex';

    public const OIDC_CLIENT_SECRET = 'globex-demo-secret';

    public static function acmeEntityId(): string
    {
        return 'https://acme.test:8443/sso/saml/'.self::ACME_CONNECTION_ID.'/metadata';
    }

    public static function acmeAcs(): string
    {
        return 'https://acme.test:8443/sso/saml/'.self::ACME_CONNECTION_ID.'/acs';
    }

    public static function globexCallback(): string
    {
        return 'https://globex.test:8443/sso/oidc/'.self::GLOBEX_CONNECTION_ID.'/callback';
    }
}
