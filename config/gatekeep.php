<?php

declare(strict_types=1);
use App\Models\User;
use Gatekeep\Integrations\Stancl\StanclTenantResolver;
use Gatekeep\Provisioning\DefaultUserProvisioner;
use Gatekeep\Resolvers\EmailDomainResolver;
use Gatekeep\Resolvers\SubdomainResolver;

return [
    'route_prefix' => 'sso',
    'register_routes' => true,
    'middleware' => ['web'],
    'user_model' => User::class,
    'guard' => 'web',
    'home' => '/dashboard',
    'resolvers' => [
        StanclTenantResolver::class,
        EmailDomainResolver::class,
        SubdomainResolver::class,
    ],
    'enforce_sso' => false,
    'subdomain' => [
        'base_domain' => env('GATEKEEP_BASE_DOMAIN'),
    ],
    'saml' => [
        'sp_entity_id' => env('GATEKEEP_SP_ENTITY_ID'),
        'want_assertions_signed' => true,
        'want_messages_signed' => false,
        'allow_idp_initiated' => false,
        'clock_skew_seconds' => 120,
        'signature_algorithm' => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    ],
    'oidc' => [
        'scopes' => ['openid', 'email', 'profile'],
        'use_pkce' => true,
        'clock_skew_seconds' => 120,
        'jwks_cache_seconds' => 3600,
        'discovery_cache_seconds' => 3600,
    ],
    'outbound' => [
        'allowed_private_hosts' => [],
    ],
    'provisioning' => [
        'jit' => true,
        'update_on_login' => true,
        'provisioner' => DefaultUserProvisioner::class,
    ],
    'replay' => [
        'store' => 'database',
    ],
    'metadata_refresh' => [
        'enabled' => true,
        'schedule' => 'daily',
    ],
    'metadata' => [
        'max_bytes' => 262144,
    ],
    'audit' => [
        'enabled' => true,
        'retention_days' => 90,
    ],
    'redirect' => [
        'allowed_hosts' => [],
    ],
    'rate_limits' => [
        'discover_per_minute' => 10,
        'acs_per_minute' => 30,
        'login_per_minute' => 60,
        'metadata_per_minute' => 60,
    ],
    'admin' => [
        'enabled' => false,
        'route_prefix' => 'sso/admin',
        'middleware' => ['web', 'auth'],
    ],
];
