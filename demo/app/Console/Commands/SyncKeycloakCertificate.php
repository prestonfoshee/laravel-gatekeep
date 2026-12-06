<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Support\DemoTenants;
use DOMDocument;
use DOMElement;
use DOMNode;
use Gatekeep\Models\SsoConnection;
use Illuminate\Console\Command;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use Throwable;

final class SyncKeycloakCertificate extends Command
{
    protected $signature = 'demo:sync-keycloak';

    protected $description = 'Copy the Keycloak SAML signing certificate onto the Acme connection';

    public function handle(): int
    {
        try {
            $metadata = $this->metadata();
            $certificate = $this->signingCertificate($metadata);
            $this->assertDiscovery();
        } catch (RuntimeException $exception) {
            $this->error($exception->getMessage());

            return self::FAILURE;
        }

        $connection = SsoConnection::query()->find(DemoTenants::ACME_CONNECTION_ID);

        if (! $connection instanceof SsoConnection) {
            $this->error('The Acme SAML connection is not seeded.');

            return self::FAILURE;
        }

        $config = $connection->config;
        $config['x509_certs'] = [$certificate];
        $connection->config = $config;
        $connection->save();

        $this->info('Acme is using the Keycloak SAML signing certificate.');

        return self::SUCCESS;
    }

    private function metadata(): string
    {
        $deadline = time() + 180;
        $lastStatus = 'no response';

        while (time() < $deadline) {
            try {
                $response = Http::withOptions([
                    'timeout' => 5,
                    'connect_timeout' => 2,
                ])->withoutRedirecting()->get('http://keycloak:8080/realms/gatekeep/protocol/saml/descriptor');
            } catch (ConnectionException $exception) {
                $lastStatus = $exception->getMessage();
                $this->line('Waiting for Keycloak.');
                sleep(2);

                continue;
            }

            if ($response->successful()) {
                return $response->body();
            }

            $location = $response->header('Location');
            $lastStatus = 'HTTP '.$response->status();

            if (is_string($location) && $location !== '') {
                $lastStatus .= ' redirect to '.$location;
            }

            $this->line('Waiting for Keycloak.');
            sleep(2);
        }

        throw new RuntimeException('Keycloak did not publish SAML metadata ('.$lastStatus.').');
    }

    private function assertDiscovery(): void
    {
        try {
            $response = Http::withOptions([
                'timeout' => 5,
                'connect_timeout' => 2,
            ])->acceptJson()->get('http://keycloak:8080/realms/gatekeep/.well-known/openid-configuration');
        } catch (Throwable $exception) {
            throw new RuntimeException('Keycloak did not publish OpenID discovery: '.$exception->getMessage());
        }

        if (! $response->successful()) {
            throw new RuntimeException('Keycloak OpenID discovery returned HTTP '.$response->status().'.');
        }

        $issuer = $response->json('issuer');

        if ($issuer !== DemoTenants::KEYCLOAK_ISSUER) {
            $printed = is_string($issuer) ? $issuer : 'missing';

            throw new RuntimeException('Keycloak issuer is '.$printed.'. Expected '.DemoTenants::KEYCLOAK_ISSUER.'.');
        }
    }

    private function signingCertificate(string $xml): string
    {
        if (strlen($xml) > 262144 || str_contains(strtolower($xml), '<!doctype')) {
            throw new RuntimeException('The Keycloak metadata response is not usable.');
        }

        $document = new DOMDocument;
        $internal = libxml_use_internal_errors(true);
        $loaded = $document->loadXML($xml, LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($internal);

        if ($loaded !== true || $document->doctype !== null) {
            throw new RuntimeException('The Keycloak metadata response is not usable.');
        }

        $entityId = $document->documentElement?->getAttribute('entityID');

        if ($entityId !== DemoTenants::KEYCLOAK_ISSUER) {
            $printed = is_string($entityId) && $entityId !== '' ? $entityId : 'missing';

            throw new RuntimeException('Keycloak SAML entity ID is '.$printed.'. Expected '.DemoTenants::KEYCLOAK_ISSUER.'.');
        }

        $descriptors = $document->getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:metadata', 'KeyDescriptor');

        foreach ($descriptors as $descriptor) {
            if (! $descriptor instanceof DOMElement || $descriptor->getAttribute('use') !== 'signing') {
                continue;
            }

            $nodes = $descriptor->getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'X509Certificate');
            $node = $nodes->item(0);

            if ($node instanceof DOMNode) {
                return $this->pem($node->textContent ?? '');
            }
        }

        throw new RuntimeException('Keycloak did not publish a signing certificate.');
    }

    private function pem(string $body): string
    {
        $normalized = preg_replace('/\s+/', '', $body);

        if (! is_string($normalized) || $normalized === '' || preg_match('/\A[A-Za-z0-9+\/=]+\z/', $normalized) !== 1) {
            throw new RuntimeException('Keycloak did not publish a signing certificate.');
        }

        $wrapped = trim(chunk_split($normalized, 64, "\n"));
        $pem = "-----BEGIN CERTIFICATE-----\n".$wrapped."\n-----END CERTIFICATE-----\n";
        $parsed = openssl_x509_read($pem);

        if ($parsed === false) {
            throw new RuntimeException('Keycloak did not publish a signing certificate.');
        }

        return $pem;
    }
}
