<?php

declare(strict_types=1);

namespace Database\Seeders;

use App\Support\DemoTenants;
use Gatekeep\Enums\Protocol;
use Gatekeep\Models\SsoConnection;
use Illuminate\Database\Seeder;
use RuntimeException;

class SsoConnectionSeeder extends Seeder
{
    public function run(): void
    {
        $this->store(DemoTenants::ACME_CONNECTION_ID, [
            'tenant_key' => 'acme',
            'name' => 'Acme Keycloak',
            'protocol' => Protocol::Saml,
            'enabled' => true,
            'domains' => ['acme.test'],
            'config' => [
                'idp_entity_id' => DemoTenants::KEYCLOAK_ISSUER,
                'sso_url' => DemoTenants::SAML_SSO_URL,
                'sp_entity_id' => DemoTenants::acmeEntityId(),
                'x509_certs' => [$this->placeholderCertificate()],
            ],
            'attribute_map' => ['preset' => 'generic'],
            'provisioning' => [
                'jit' => true,
                'update_on_login' => true,
                'enforce_sso' => false,
                'allowed_domains' => ['acme.test'],
            ],
        ]);

        $this->store(DemoTenants::GLOBEX_CONNECTION_ID, [
            'tenant_key' => 'globex',
            'name' => 'Globex Keycloak',
            'protocol' => Protocol::Oidc,
            'enabled' => true,
            'domains' => ['globex.test'],
            'config' => [
                'issuer' => DemoTenants::KEYCLOAK_ISSUER,
                'client_id' => DemoTenants::OIDC_CLIENT_ID,
                'client_secret' => DemoTenants::OIDC_CLIENT_SECRET,
                'redirect_uri' => DemoTenants::globexCallback(),
            ],
            'attribute_map' => ['preset' => 'generic'],
            'provisioning' => [
                'jit' => true,
                'update_on_login' => true,
                'enforce_sso' => false,
                'allowed_domains' => ['globex.test'],
            ],
        ]);
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    private function store(string $id, array $attributes): void
    {
        $connection = SsoConnection::query()->find($id);

        if (! $connection instanceof SsoConnection) {
            $connection = new SsoConnection;
            $connection->id = $id;
        }

        $connection->fill($attributes);
        $connection->save();
    }

    /**
     * Replaced by demo:sync-keycloak once Keycloak has published its signing key.
     */
    private function placeholderCertificate(): string
    {
        $key = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        if ($key === false) {
            throw new RuntimeException('Could not create a placeholder IdP certificate.');
        }

        $csr = openssl_csr_new(['commonName' => 'Gatekeep Demo Placeholder'], $key);

        if ($csr === false) {
            throw new RuntimeException('Could not create a placeholder IdP certificate.');
        }

        $signed = openssl_csr_sign($csr, null, $key, 1);

        if ($signed === false) {
            throw new RuntimeException('Could not create a placeholder IdP certificate.');
        }

        $exported = openssl_x509_export($signed, $certificate);

        if ($exported !== true || ! is_string($certificate) || $certificate === '') {
            throw new RuntimeException('Could not create a placeholder IdP certificate.');
        }

        return $certificate;
    }
}
