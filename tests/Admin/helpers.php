<?php

declare(strict_types=1);

use Gatekeep\Facades\Gatekeep;
use Gatekeep\Tests\Fixtures\User;
use Gatekeep\Tests\Support\SamlResponseFactory;
use Illuminate\Support\Facades\URL;

function asTenant(string $host): void
{
    $url = 'http://'.$host;
    config(['app.url' => $url]);
    URL::forceRootUrl($url);
}

function actAsAdmin(bool $authorize = true): User
{
    $user = User::query()->create([
        'name' => 'Admin User',
        'email' => 'admin@acme.test',
        'password' => 'secret',
    ]);

    test()->actingAs($user);

    if ($authorize) {
        Gatekeep::authorizeAdminUsing(fn (): bool => true);
    }

    return $user;
}

/**
 * @param  array<string, mixed>  $overrides
 * @return array<string, mixed>
 */
function adminConnectionPayload(array $overrides = []): array
{
    $payload = [
        'name' => 'Okta',
        'protocol' => 'saml',
        'enabled' => true,
        'domains' => ['acme.com'],
        'attribute_map' => [
            'preset' => 'okta',
            'email' => '',
            'first_name' => '',
            'last_name' => '',
            'groups' => '',
        ],
        'provisioning' => [
            'jit' => true,
            'update_on_login' => true,
            'enforce_sso' => false,
            'allowed_domains' => '',
        ],
        'saml' => [
            'idp_entity_id' => 'https://idp.acme.test/entity',
            'sso_url' => 'https://idp.acme.test/sso',
            'x509_certs' => SamlResponseFactory::certificate(),
            'allow_idp_initiated' => false,
            'sp_entity_id' => '',
            'metadata_url' => '',
        ],
        'oidc' => [
            'issuer' => 'https://idp.acme.test',
            'client_id' => 'gatekeep-client',
            'client_secret' => 'gatekeep-secret',
            'redirect_uri' => '',
            'scopes' => 'openid email profile',
        ],
    ];

    foreach ($overrides as $key => $value) {
        if (! is_string($key)) {
            continue;
        }

        if (is_array($value) && isset($payload[$key]) && is_array($payload[$key]) && ! array_is_list($value)) {
            /** @var array<string, mixed> $current */
            $current = $payload[$key];
            $payload[$key] = array_replace($current, $value);

            continue;
        }

        $payload[$key] = $value;
    }

    return $payload;
}

function adminFixture(string $name): string
{
    $contents = file_get_contents(dirname(__DIR__).'/fixtures/'.$name);

    if (! is_string($contents) || $contents === '') {
        throw new RuntimeException('Missing fixture '.$name);
    }

    return $contents;
}
