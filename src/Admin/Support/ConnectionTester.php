<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Support;

use Gatekeep\Enums\Protocol;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Oidc\OidcClient;
use Gatekeep\Validation\ConnectionConfigValidator;
use Illuminate\Validation\ValidationException;
use OpenSSLCertificate;
use Throwable;

final class ConnectionTester
{
    public function __construct(
        private readonly ConnectionConfigValidator $validator,
        private readonly OidcClient $oidc,
    ) {}

    /**
     * @return array{ok: bool, message: string}
     */
    public function test(SsoConnection $connection): array
    {
        try {
            if ($connection->protocol === Protocol::Oidc) {
                return $this->testOidc($connection);
            }

            return $this->testSaml($connection);
        } catch (ValidationException) {
            return $this->failure('The connection configuration is incomplete.');
        } catch (SsoException $exception) {
            return $this->failure($exception->getMessage());
        } catch (Throwable) {
            return $this->failure('The connection test failed.');
        }
    }

    /**
     * @return array{ok: bool, message: string}
     */
    private function testOidc(SsoConnection $connection): array
    {
        $issuer = $connection->config['issuer'] ?? null;

        if (! is_string($issuer) || $issuer === '') {
            return $this->failure('The connection configuration is incomplete.');
        }

        $document = $this->oidc->discover($issuer, fresh: true);

        return [
            'ok' => true,
            'message' => 'Discovery succeeded for '.$document->issuer.'.',
        ];
    }

    /**
     * @return array{ok: bool, message: string}
     */
    private function testSaml(SsoConnection $connection): array
    {
        $this->validator->validate(Protocol::Saml, $connection->config);
        $certificates = $connection->config['x509_certs'] ?? null;

        if (! is_array($certificates) || $this->readableCertificates($certificates) === 0) {
            return $this->failure('The SAML certificate could not be read.');
        }

        return [
            'ok' => true,
            'message' => 'The SAML connection is ready.',
        ];
    }

    /**
     * @param  array<mixed>  $certificates
     */
    private function readableCertificates(array $certificates): int
    {
        $readable = 0;

        foreach ($certificates as $certificate) {
            if (is_string($certificate) && $this->certificateReads($certificate)) {
                $readable++;
            }
        }

        return $readable;
    }

    private function certificateReads(string $certificate): bool
    {
        set_error_handler(static fn (): bool => true);

        try {
            $parsed = openssl_x509_read($certificate);
        } finally {
            restore_error_handler();
        }

        return $parsed instanceof OpenSSLCertificate;
    }

    /**
     * @return array{ok: bool, message: string}
     */
    private function failure(string $message): array
    {
        return [
            'ok' => false,
            'message' => $message,
        ];
    }
}
