<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Support;

use Gatekeep\Enums\Protocol;
use Gatekeep\Exceptions\DuplicateDomainException;
use Gatekeep\Exceptions\MetadataImportException;
use Gatekeep\Metadata\MetadataImporter;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Support\DomainNormalizer;
use Gatekeep\Validation\ConnectionConfigValidator;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;

final class ConnectionStore
{
    public function __construct(
        private readonly ConnectionConfigValidator $validator,
        private readonly MetadataImporter $metadata,
    ) {}

    public function create(string $tenantKey, ConnectionInput $input): SsoConnection
    {
        return $this->persist(new SsoConnection, $tenantKey, $input, null);
    }

    public function update(SsoConnection $connection, ConnectionInput $input): SsoConnection
    {
        return $this->persist($connection, $connection->tenant_key, $input, $connection);
    }

    private function persist(SsoConnection $connection, string $tenantKey, ConnectionInput $input, ?SsoConnection $existing): SsoConnection
    {
        try {
            $saved = DB::transaction(function () use ($connection, $tenantKey, $input, $existing): SsoConnection {
                $this->fill($connection, $tenantKey, $input, $existing);
                $connection->save();
                $this->importIfNeeded($connection, $input);

                return $connection->refresh();
            });
        } catch (DuplicateDomainException) {
            throw ValidationException::withMessages([
                'domains' => 'That domain is already assigned to another connection.',
            ]);
        } catch (MetadataImportException $exception) {
            throw ValidationException::withMessages([
                'saml.metadata_url' => $exception->getMessage(),
            ]);
        }

        return $saved;
    }

    private function fill(SsoConnection $connection, string $tenantKey, ConnectionInput $input, ?SsoConnection $existing): void
    {
        $connection->fill([
            'tenant_key' => $tenantKey,
            'name' => $input->name,
            'protocol' => $input->protocol,
            'enabled' => $input->enabled,
            'domains' => $this->domains($input),
            'config' => $this->config($input, $existing),
            'attribute_map' => $this->attributeMap($input),
            'provisioning' => $this->provisioning($input),
            'metadata_url' => $this->metadataUrl($input),
        ]);

        if ($input->protocol !== Protocol::Saml) {
            $connection->metadata_refreshed_at = null;
        }
    }

    private function importIfNeeded(SsoConnection $connection, ConnectionInput $input): void
    {
        if ($input->protocol !== Protocol::Saml || $this->hasManualSaml($input)) {
            return;
        }

        $url = $input->saml['metadata_url'];

        if ($url === '') {
            return;
        }

        $this->metadata->importFromUrl($connection, $url);
    }

    /**
     * @return list<string>
     */
    private function domains(ConnectionInput $input): array
    {
        try {
            return DomainNormalizer::normalizeMany($input->domains);
        } catch (InvalidArgumentException $exception) {
            throw ValidationException::withMessages([
                'domains' => $exception->getMessage(),
            ]);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function config(ConnectionInput $input, ?SsoConnection $existing): array
    {
        if ($input->protocol === Protocol::Oidc) {
            return $this->oidcConfig($input, $existing);
        }

        if ($this->hasManualSaml($input)) {
            return $this->manualSaml($input);
        }

        if ($input->saml['metadata_url'] !== '') {
            return $this->placeholder($input);
        }

        throw ValidationException::withMessages([
            'saml.idp_entity_id' => 'Provide the entity ID, SSO URL, and a certificate, or a metadata URL.',
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function manualSaml(ConnectionInput $input): array
    {
        return $this->validate(Protocol::Saml, [
            ...$this->samlFlags($input),
            'idp_entity_id' => $input->saml['idp_entity_id'],
            'sso_url' => $input->saml['sso_url'],
            'x509_certs' => $this->certificates($input->saml['x509_certs']),
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function placeholder(ConnectionInput $input): array
    {
        return [
            ...$this->samlFlags($input),
            'idp_entity_id' => 'https://pending.invalid/entity',
            'sso_url' => 'https://pending.invalid/sso',
            'x509_certs' => ['pending'],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function oidcConfig(ConnectionInput $input, ?SsoConnection $existing): array
    {
        $secret = $input->oidc['client_secret'];

        if ($secret === '' && $existing !== null && $existing->protocol === Protocol::Oidc) {
            $current = $existing->config['client_secret'] ?? null;

            if (is_string($current) && $current !== '') {
                $secret = $current;
            }
        }

        $config = [
            'issuer' => $input->oidc['issuer'],
            'client_id' => $input->oidc['client_id'],
            'client_secret' => $secret,
        ];
        $redirect = $input->oidc['redirect_uri'];

        if ($redirect !== '') {
            $config['redirect_uri'] = $redirect;
        }

        $scopes = $this->split($input->oidc['scopes'], '/[\s,]+/');

        if ($scopes !== []) {
            $config['scopes'] = $scopes;
        }

        return $this->validate(Protocol::Oidc, $config);
    }

    /**
     * @param  array<string, mixed>  $config
     * @return array<string, mixed>
     */
    private function validate(Protocol $protocol, array $config): array
    {
        try {
            return $this->validator->validate($protocol, $config);
        } catch (ValidationException $exception) {
            $messages = [];

            foreach ($exception->errors() as $key => $errors) {
                $messages[$protocol->value.'.'.$key] = $errors;
            }

            throw ValidationException::withMessages($messages);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function samlFlags(ConnectionInput $input): array
    {
        $flags = [
            'allow_idp_initiated' => $input->saml['allow_idp_initiated'],
        ];
        $entityId = $input->saml['sp_entity_id'];

        if ($entityId !== '') {
            $flags['sp_entity_id'] = $entityId;
        }

        return $flags;
    }

    private function hasManualSaml(ConnectionInput $input): bool
    {
        return $input->saml['idp_entity_id'] !== ''
            && $input->saml['sso_url'] !== ''
            && trim($input->saml['x509_certs']) !== '';
    }

    private function metadataUrl(ConnectionInput $input): ?string
    {
        if ($input->protocol !== Protocol::Saml) {
            return null;
        }

        $url = $input->saml['metadata_url'];

        return $url === '' ? null : $url;
    }

    /**
     * @return array<string, mixed>
     */
    private function attributeMap(ConnectionInput $input): array
    {
        $map = [
            'preset' => $input->attributeMap['preset'],
        ];

        foreach (['email', 'first_name', 'last_name', 'groups'] as $field) {
            $names = $this->split($input->attributeMap[$field], '/\s*[\n,]+\s*/');

            if ($names !== []) {
                $map[$field] = $names;
            }
        }

        return $map;
    }

    /**
     * @return array<string, mixed>
     */
    private function provisioning(ConnectionInput $input): array
    {
        $provisioning = [
            'jit' => $input->provisioning['jit'],
            'update_on_login' => $input->provisioning['update_on_login'],
            'enforce_sso' => $input->provisioning['enforce_sso'],
        ];
        $role = $input->provisioning['default_role'];

        if ($role !== '') {
            $provisioning['default_role'] = $role;
        }

        $allowed = $this->split($input->provisioning['allowed_domains'], '/[\s,]+/');

        if ($allowed === []) {
            return $provisioning;
        }

        try {
            $provisioning['allowed_domains'] = DomainNormalizer::normalizeMany($allowed);
        } catch (InvalidArgumentException $exception) {
            throw ValidationException::withMessages([
                'provisioning.allowed_domains' => $exception->getMessage(),
            ]);
        }

        return $provisioning;
    }

    /**
     * @return list<string>
     */
    private function certificates(string $text): array
    {
        $text = trim($text);

        if ($text === '') {
            return [];
        }

        if (str_contains($text, 'BEGIN CERTIFICATE')) {
            preg_match_all('/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/s', $text, $matches);
            $certificates = [];

            foreach ($matches[0] as $certificate) {
                if (trim($certificate) !== '') {
                    $certificates[] = trim($certificate)."\n";
                }
            }

            if ($certificates !== []) {
                return $certificates;
            }
        }

        return [$text];
    }

    /**
     * @return list<string>
     */
    private function split(string $value, string $pattern): array
    {
        $parts = preg_split($pattern, trim($value));

        if ($parts === false) {
            return [];
        }

        $items = [];

        foreach ($parts as $part) {
            if ($part !== '') {
                $items[] = $part;
            }
        }

        return $items;
    }
}
