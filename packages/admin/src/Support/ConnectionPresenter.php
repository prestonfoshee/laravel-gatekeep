<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Support;

use Gatekeep\Enums\Protocol;
use Gatekeep\Models\SsoConnection;

final class ConnectionPresenter
{
    /**
     * @return array{id: string, name: string, protocol: string, enabled: bool, domains: list<string>, edit_url: string}
     */
    public function summary(SsoConnection $connection): array
    {
        return [
            'id' => $connection->id,
            'name' => $connection->name,
            'protocol' => $connection->protocol->value,
            'enabled' => $connection->enabled,
            'domains' => $connection->domains,
            'edit_url' => route('gatekeep.admin.connections.edit', $connection),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function detail(SsoConnection $connection): array
    {
        return [
            'id' => $connection->id,
            'secret_set' => $this->secretSet($connection),
            'values' => $this->values($connection),
            'endpoints' => [
                'acs_url' => route('gatekeep.saml.acs', $connection),
                'sp_metadata_url' => route('gatekeep.saml.metadata', $connection),
                'oidc_callback_url' => route('gatekeep.oidc.callback', $connection),
            ],
            'actions' => [
                'update' => route('gatekeep.admin.connections.update', $connection),
                'import' => route('gatekeep.admin.connections.metadata', $connection),
                'test' => route('gatekeep.admin.connections.test', $connection),
                'index' => route('gatekeep.admin.connections.index'),
            ],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function values(SsoConnection $connection): array
    {
        $config = $connection->config;
        $map = is_array($connection->attribute_map) ? $connection->attribute_map : [];
        $provisioning = is_array($connection->provisioning) ? $connection->provisioning : [];

        return [
            'name' => $connection->name,
            'enabled' => $connection->enabled,
            'protocol' => $connection->protocol->value,
            'domains' => implode("\n", $connection->domains),
            'attribute_map' => [
                'preset' => $this->preset($map),
                'email' => $this->joined($map['email'] ?? null),
                'first_name' => $this->joined($map['first_name'] ?? null),
                'last_name' => $this->joined($map['last_name'] ?? null),
                'groups' => $this->joined($map['groups'] ?? null),
            ],
            'provisioning' => [
                'jit' => $this->flag($provisioning, 'jit'),
                'update_on_login' => $this->flag($provisioning, 'update_on_login'),
                'enforce_sso' => $this->flag($provisioning, 'enforce_sso'),
                'default_role' => $this->string($provisioning['default_role'] ?? null),
                'allowed_domains' => $this->joined($provisioning['allowed_domains'] ?? null),
            ],
            'saml' => [
                'idp_entity_id' => $this->string($config['idp_entity_id'] ?? null),
                'sso_url' => $this->string($config['sso_url'] ?? null),
                'x509_certs' => $this->joined($config['x509_certs'] ?? null, "\n"),
                'allow_idp_initiated' => ($config['allow_idp_initiated'] ?? null) === true,
                'sp_entity_id' => $this->string($config['sp_entity_id'] ?? null),
                'metadata_url' => $connection->metadata_url ?? '',
            ],
            'oidc' => [
                'issuer' => $this->string($config['issuer'] ?? null),
                'client_id' => $this->string($config['client_id'] ?? null),
                'client_secret' => '',
                'redirect_uri' => $this->string($config['redirect_uri'] ?? null),
                'scopes' => $this->joined($config['scopes'] ?? null, ' '),
            ],
        ];
    }

    private function secretSet(SsoConnection $connection): bool
    {
        if ($connection->protocol !== Protocol::Oidc) {
            return false;
        }

        $secret = $connection->config['client_secret'] ?? null;

        return is_string($secret) && $secret !== '';
    }

    /**
     * @param  array<string, mixed>  $map
     */
    private function preset(array $map): string
    {
        $preset = $map['preset'] ?? null;

        if (is_string($preset) && in_array($preset, ['okta', 'entra', 'google', 'generic'], true)) {
            return $preset;
        }

        return 'generic';
    }

    /**
     * @param  array<string, mixed>  $provisioning
     */
    private function flag(array $provisioning, string $key): bool
    {
        return ($provisioning[$key] ?? null) === true;
    }

    private function joined(mixed $value, string $separator = "\n"): string
    {
        if (is_string($value)) {
            return $value;
        }

        if (! is_array($value)) {
            return '';
        }

        $items = [];

        foreach ($value as $item) {
            if (is_string($item) && $item !== '') {
                $items[] = $item;
            }
        }

        return implode($separator, $items);
    }

    private function string(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }
}
