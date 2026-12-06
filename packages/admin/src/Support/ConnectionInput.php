<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Support;

use Gatekeep\Enums\Protocol;

final readonly class ConnectionInput
{
    /**
     * @param  list<string>  $domains
     * @param  array{preset: string, email: string, first_name: string, last_name: string, groups: string}  $attributeMap
     * @param  array{jit: bool, update_on_login: bool, enforce_sso: bool, default_role: string, allowed_domains: string}  $provisioning
     * @param  array{idp_entity_id: string, sso_url: string, x509_certs: string, allow_idp_initiated: bool, sp_entity_id: string, metadata_url: string}  $saml
     * @param  array{issuer: string, client_id: string, client_secret: string, redirect_uri: string, scopes: string}  $oidc
     */
    public function __construct(
        public string $name,
        public Protocol $protocol,
        public bool $enabled,
        public array $domains,
        public array $attributeMap,
        public array $provisioning,
        public array $saml,
        public array $oidc,
    ) {}
}
