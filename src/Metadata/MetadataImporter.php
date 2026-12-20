<?php

declare(strict_types=1);

namespace Gatekeep\Metadata;

use Gatekeep\Events\IdpCertificateChanged;
use Gatekeep\Events\IdpMetadataRefreshed;
use Gatekeep\Exceptions\MetadataImportException;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Support\OutboundHttpClient;
use Gatekeep\ValueObjects\ImportedIdpMetadata;
use Illuminate\Support\Facades\Event;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\IdPMetadataParser;
use Throwable;

/**
 * Imports IdP metadata from an XML document or an HTTPS URL.
 *
 * Remote documents are fetched through OutboundHttpClient. parseRemoteXML() is not
 * used: it follows redirects, allows plain HTTP, and disables peer verification.
 */
final class MetadataImporter
{
    public function __construct(private readonly OutboundHttpClient $http) {}

    public function fromXml(string $xml): ImportedIdpMetadata
    {
        if ($xml === '') {
            throw new MetadataImportException('The identity provider metadata could not be imported.');
        }

        if (strlen($xml) > $this->maxBytes()) {
            throw new MetadataImportException('The identity provider metadata is too large.');
        }

        try {
            $parsed = IdPMetadataParser::parseXML($xml);
        } catch (Throwable) {
            throw new MetadataImportException('The identity provider metadata could not be imported.');
        }

        return $this->metadataFromParsed($parsed);
    }

    public function fetchFromUrl(string $url): ImportedIdpMetadata
    {
        return $this->fromXml($this->fetch(trim($url)));
    }

    public function importFromUrl(SsoConnection $connection, string $url): void
    {
        $url = trim($url);

        $this->apply($connection, $this->fetchFromUrl($url), $url);
    }

    /**
     * @param  array<string, mixed>|null  $baseConfig
     */
    public function apply(
        SsoConnection $connection,
        ImportedIdpMetadata $metadata,
        ?string $metadataUrl = null,
        ?array $baseConfig = null,
    ): void {
        $previous = $this->certificateBodies($this->configuredCertificates($connection));
        $imported = $this->certificateBodies($metadata->certificates);

        $config = $baseConfig ?? $connection->config;
        $config['idp_entity_id'] = $metadata->entityId;
        $config['sso_url'] = $metadata->ssoUrl;
        $config['x509_certs'] = $metadata->certificates;
        $connection->config = $config;
        $connection->metadata_refreshed_at = now();

        if ($metadataUrl !== null) {
            $connection->metadata_url = $metadataUrl;
        }

        $connection->save();

        if ($previous !== $imported) {
            Event::dispatch(new IdpCertificateChanged($connection->id));
        }

        Event::dispatch(new IdpMetadataRefreshed($connection->id, $connection->metadata_url));
    }

    /**
     * @param  array<mixed>  $parsed
     */
    private function metadataFromParsed(array $parsed): ImportedIdpMetadata
    {
        $idp = $parsed['idp'] ?? null;

        if (! is_array($idp)) {
            throw new MetadataImportException('The identity provider metadata could not be imported.');
        }

        $entityId = $idp['entityId'] ?? null;
        $service = $idp['singleSignOnService'] ?? null;

        if (! is_string($entityId) || $entityId === '' || ! is_array($service)) {
            throw new MetadataImportException('The identity provider metadata could not be imported.');
        }

        $url = $service['url'] ?? null;
        $binding = $service['binding'] ?? null;

        if (! is_string($url) || ! $this->isHttpsUrl($url) || $binding !== Constants::BINDING_HTTP_REDIRECT) {
            throw new MetadataImportException('The identity provider metadata could not be imported.');
        }

        return new ImportedIdpMetadata($entityId, $url, $this->certificates($idp));
    }

    private function isHttpsUrl(string $url): bool
    {
        if (filter_var($url, FILTER_VALIDATE_URL) === false) {
            return false;
        }

        $scheme = parse_url($url, PHP_URL_SCHEME);
        $host = parse_url($url, PHP_URL_HOST);

        return is_string($scheme) && strtolower($scheme) === 'https' && is_string($host) && $host !== '';
    }

    /**
     * @param  array<mixed>  $idp
     * @return list<string>
     */
    private function certificates(array $idp): array
    {
        $raw = [];
        $multi = $idp['x509certMulti'] ?? null;

        if (is_array($multi)) {
            $signing = $multi['signing'] ?? null;

            if (is_array($signing)) {
                foreach ($signing as $certificate) {
                    if (is_string($certificate) && trim($certificate) !== '') {
                        $raw[] = $certificate;
                    }
                }
            }
        }

        if ($raw === []) {
            $single = $idp['x509cert'] ?? null;

            if (is_string($single) && trim($single) !== '') {
                $raw[] = $single;
            }
        }

        $certificates = [];

        foreach ($raw as $certificate) {
            $pem = $this->pem($certificate);

            if (! in_array($pem, $certificates, true)) {
                $certificates[] = $pem;
            }
        }

        if ($certificates === []) {
            throw new MetadataImportException('The identity provider metadata could not be imported.');
        }

        return $certificates;
    }

    private function fetch(string $url): string
    {
        try {
            return $this->http->get(
                url: $url,
                headers: ['Accept' => 'application/samlmetadata+xml, application/xml, text/xml'],
                maxBytes: $this->maxBytes(),
            );
        } catch (SsoException $exception) {
            throw match ($exception->getCode()) {
                OutboundHttpClient::ERROR_URL_NOT_ALLOWED => new MetadataImportException('The metadata URL is not allowed.', 0, $exception),
                OutboundHttpClient::ERROR_TOO_LARGE => new MetadataImportException('The identity provider metadata is too large.', 0, $exception),
                default => new MetadataImportException('The identity provider metadata could not be imported.', 0, $exception),
            };
        }
    }

    private function pem(string $certificate): string
    {
        $body = preg_replace('/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/', '', $certificate);
        $body = is_string($body) ? $body : '';
        $wrapped = trim(chunk_split($body, 64, "\n"));

        return "-----BEGIN CERTIFICATE-----\n".$wrapped."\n-----END CERTIFICATE-----\n";
    }

    /**
     * @return list<string>
     */
    private function configuredCertificates(SsoConnection $connection): array
    {
        $certificates = $connection->config['x509_certs'] ?? null;

        if (! is_array($certificates)) {
            return [];
        }

        $values = [];

        foreach ($certificates as $certificate) {
            if (is_string($certificate)) {
                $values[] = $certificate;
            }
        }

        return $values;
    }

    /**
     * @param  list<string>  $certificates
     * @return list<string>
     */
    private function certificateBodies(array $certificates): array
    {
        $bodies = [];

        foreach ($certificates as $certificate) {
            $body = preg_replace('/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/', '', $certificate);

            if (is_string($body) && $body !== '') {
                $bodies[] = $body;
            }
        }

        sort($bodies);

        return $bodies;
    }

    private function maxBytes(): int
    {
        $configured = config('gatekeep.metadata.max_bytes', 262144);
        $max = is_numeric($configured) ? (int) $configured : 262144;

        return max(1, $max);
    }
}
