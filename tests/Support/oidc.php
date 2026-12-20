<?php

declare(strict_types=1);

use Gatekeep\Contracts\HostResolver;
use Gatekeep\Enums\Protocol;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Tests\Support\StaticHostResolver;
use GuzzleHttp\Promise\PromiseInterface;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;

/**
 * @param  array<string, mixed>  $overrides
 */
function oidcConnection(array $overrides = []): SsoConnection
{
    /** @var array<string, mixed> $config */
    $config = $overrides['config'] ?? [
        'issuer' => 'https://idp.acme.test',
        'client_id' => 'gatekeep-client',
        'client_secret' => 'gatekeep-secret',
    ];

    unset($overrides['config']);

    return ssoConnection(array_replace([
        'name' => 'Acme OIDC',
        'protocol' => Protocol::Oidc,
        'config' => $config,
    ], $overrides));
}

/**
 * @return array<string, mixed>
 */
function oidcDiscovery(): array
{
    return [
        'issuer' => 'https://idp.acme.test',
        'authorization_endpoint' => 'https://idp.acme.test/authorize',
        'token_endpoint' => 'https://idp.acme.test/token',
        'jwks_uri' => 'https://idp.acme.test/jwks',
        'userinfo_endpoint' => 'https://idp.acme.test/userinfo',
        'response_types_supported' => ['code'],
        'subject_types_supported' => ['public'],
        'id_token_signing_alg_values_supported' => ['RS256'],
    ];
}

/**
 * @return array{keys: list<array<string, mixed>>}
 */
function oidcJwks(string $kid = 'key-1'): array
{
    $jwk = (new JWKFactory)->fromKey(oidcPrivateKey(), null, [
        'alg' => 'RS256',
        'kid' => $kid,
        'use' => 'sig',
    ])->toPublic()->jsonSerialize();

    if (! is_array($jwk)) {
        throw new RuntimeException('Unable to publish the OIDC test key.');
    }

    /** @var array<string, mixed> $jwk */
    return ['keys' => [$jwk]];
}

/**
 * @param  array<string, mixed>  $claims
 */
function oidcIdToken(array $claims, string $kid = 'key-1'): string
{
    $payload = json_encode(array_replace([
        'iss' => 'https://idp.acme.test',
        'aud' => 'gatekeep-client',
        'sub' => 'user-1',
        'iat' => time(),
        'exp' => time() + 300,
    ], $claims), JSON_THROW_ON_ERROR);

    if (! is_string($payload)) {
        throw new RuntimeException('Unable to encode the OIDC test token.');
    }

    $manager = new AlgorithmManager([new RS256]);
    $jwk = (new JWKFactory)->fromKey(oidcPrivateKey(), null, [
        'alg' => 'RS256',
        'kid' => $kid,
        'use' => 'sig',
    ]);
    $jws = (new JWSBuilder($manager))
        ->withPayload($payload)
        ->addSignature($jwk, ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $kid])
        ->build();

    return (new CompactSerializer)->serialize($jws);
}

/**
 * @param  array<string, mixed>  $claims
 */
function oidcUnsignedToken(array $claims, string $alg = 'none'): string
{
    $header = json_encode(['alg' => $alg, 'typ' => 'JWT'], JSON_THROW_ON_ERROR);
    $payload = json_encode(array_replace([
        'iss' => 'https://idp.acme.test',
        'aud' => 'gatekeep-client',
        'sub' => 'user-1',
        'iat' => time(),
        'exp' => time() + 300,
    ], $claims), JSON_THROW_ON_ERROR);

    if (! is_string($header) || ! is_string($payload)) {
        throw new RuntimeException('Unable to encode the OIDC test token.');
    }

    return oidcBase64Url($header).'.'.oidcBase64Url($payload).'.';
}

/**
 * @param  array{discovery?: array<string, mixed>, id_token?: string, jwks?: array<string, mixed>, userinfo?: array<string, mixed>}  $options
 */
function oidcHttp(Request $request, array $options = []): PromiseInterface
{
    $path = parse_url($request->url(), PHP_URL_PATH);
    $path = is_string($path) ? $path : '';

    if (str_ends_with($path, '/.well-known/openid-configuration')) {
        return Http::response($options['discovery'] ?? oidcDiscovery());
    }

    if (str_ends_with($path, '/jwks')) {
        return Http::response($options['jwks'] ?? oidcJwks());
    }

    if (str_ends_with($path, '/token')) {
        return Http::response([
            'access_token' => 'access-token-value',
            'token_type' => 'Bearer',
            'id_token' => $options['id_token'] ?? '',
        ]);
    }

    if (str_ends_with($path, '/userinfo')) {
        return Http::response($options['userinfo'] ?? [
            'sub' => 'user-1',
            'email' => 'alice@acme.com',
            'email_verified' => true,
            'given_name' => 'Alice',
            'family_name' => 'Adams',
            'groups' => ['engineering'],
        ]);
    }

    return Http::response('not found', 404);
}

function oidcPrivateKey(): string
{
    static $pem = null;

    if (is_string($pem)) {
        return $pem;
    }

    $key = openssl_pkey_new([
        'private_key_bits' => 2048,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);

    if ($key === false) {
        throw new RuntimeException('Unable to generate the OIDC test key.');
    }

    $exported = '';

    if (! openssl_pkey_export($key, $exported)) {
        throw new RuntimeException('Unable to export the OIDC test key.');
    }

    $pem = $exported;

    return $pem;
}

function oidcBase64Url(string $value): string
{
    return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
}

/**
 * @param  array<string, list<string>>|null  $hosts
 */
function fakeOidc(callable $callback, ?array $hosts = null): void
{
    app()->instance(HostResolver::class, new StaticHostResolver($hosts ?? [
        'idp.acme.test' => ['1.1.1.1'],
    ]));
    Http::swap(new Factory);
    Http::preventStrayRequests();
    Http::fake($callback);
}
