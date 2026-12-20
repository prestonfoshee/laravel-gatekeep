<?php

declare(strict_types=1);

use Gatekeep\Contracts\HostResolver;
use Gatekeep\Exceptions\AudienceMismatch;
use Gatekeep\Exceptions\ExpiredAssertion;
use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Oidc\IdTokenValidator;
use Gatekeep\Oidc\JwksCache;
use Gatekeep\Oidc\OidcConfiguration;
use Gatekeep\Tests\Support\StaticHostResolver;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;

beforeEach(function () {
    Cache::flush();
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.acme.test' => ['1.1.1.1'],
    ]));
    Http::preventStrayRequests();
    Http::fake([
        'https://idp.acme.test/jwks' => Http::response(oidcJwks()),
    ]);
});

it('omits the client secret from debug output', function () {
    $configuration = new OidcConfiguration(
        issuer: 'https://idp.acme.test',
        clientId: 'gatekeep-client',
        clientSecret: 'super-secret',
        redirectUri: 'https://app.test/sso/oidc/callback',
        scopes: ['openid'],
    );

    expect($configuration->__debugInfo())->toBe([
        'issuer' => 'https://idp.acme.test',
        'clientId' => 'gatekeep-client',
        'redirectUri' => 'https://app.test/sso/oidc/callback',
        'scopes' => ['openid'],
    ]);
});

it('accepts an id token that expires inside the clock skew', function () {
    $claims = validateIdToken(oidcIdToken([
        'nonce' => 'nonce-1',
        'exp' => time() - 60,
    ]));

    expect($claims['nonce'])->toBe('nonce-1');
});

it('accepts an id token when the configured clock skew is not a number', function () {
    config()->set('gatekeep.oidc.clock_skew_seconds', 'soon');

    $claims = validateIdToken(oidcIdToken([
        'nonce' => 'nonce-1',
        'nbf' => time() + 30,
    ]));

    expect($claims['sub'])->toBe('user-1');
});

it('treats a negative clock skew as no skew', function () {
    config()->set('gatekeep.oidc.clock_skew_seconds', -30);

    expect(fn () => validateIdToken(oidcIdToken([
        'nonce' => 'nonce-1',
        'nbf' => time() + 30,
    ])))->toThrow(ExpiredAssertion::class);
});

it('validates a signed token without kid when jwks has a single compatible asymmetric public key', function () {
    $claims = validateIdToken(signedPayload(idTokenPayload(), [
        'alg' => 'RS256',
        'typ' => 'JWT',
    ]));

    expect($claims['sub'])->toBe('user-1')
        ->and($claims['nonce'])->toBe('nonce-1');

    // Also succeeds when the single JWK omits optional use/alg/kid fields.
    Cache::flush();
    $minimalKey = (new JWKFactory)->fromKey(oidcPrivateKey())->toPublic()->jsonSerialize();
    Http::swap(new Factory);
    Http::preventStrayRequests();
    Http::fake([
        'https://idp.acme.test/jwks' => Http::response(['keys' => [$minimalKey]]),
    ]);

    $minimalClaims = validateIdToken(signedPayload(idTokenPayload(), [
        'alg' => 'RS256',
        'typ' => 'JWT',
    ]));

    expect($minimalClaims['sub'])->toBe('user-1');
});

it('rejects a signed token without kid when jwks contains multiple keys', function () {
    $first = oidcJwks('key-1')['keys'][0];
    $second = oidcJwks('key-2')['keys'][0];

    Http::swap(new Factory);
    Http::preventStrayRequests();
    Http::fake([
        'https://idp.acme.test/jwks' => Http::response(['keys' => [$first, $second]]),
    ]);

    expect(fn () => validateIdToken(signedPayload(idTokenPayload(), [
        'alg' => 'RS256',
        'typ' => 'JWT',
    ])))->toThrow(InvalidSignature::class);
});

it('rejects a signed token without kid when the single jwks key is incompatible or non-asymmetric', function (array $keys) {
    $uri = 'https://idp.acme.test/jwks';
    Cache::put('gatekeep.oidc.jwks.'.hash('sha256', $uri), $keys, 60);
    Http::swap(new Factory);
    Http::preventStrayRequests();
    Http::fake([
        $uri => Http::response(['keys' => $keys]),
    ]);

    expect(fn () => validateIdToken(signedPayload(idTokenPayload(), [
        'alg' => 'RS256',
        'typ' => 'JWT',
    ])))->toThrow(InvalidSignature::class);
})->with([
    'encryption key use=enc' => fn (): array => [
        (new JWKFactory)->fromKey(oidcPrivateKey(), null, ['alg' => 'RS256', 'use' => 'enc'])->toPublic()->jsonSerialize(),
    ],
    'mismatched alg' => fn (): array => [
        (new JWKFactory)->fromKey(oidcPrivateKey(), null, ['alg' => 'RS384', 'use' => 'sig'])->toPublic()->jsonSerialize(),
    ],
    'mismatched key type ec' => fn (): array => [
        (new JWKFactory)->ec('P-256', ['alg' => 'ES256', 'use' => 'sig'])->toPublic()->jsonSerialize(),
    ],
    'symmetric oct key' => fn (): array => [
        ['kty' => 'oct', 'k' => 'c2VjcmV0', 'alg' => 'RS256', 'use' => 'sig'],
    ],
    'private rsa key material' => fn (): array => [
        (new JWKFactory)->fromKey(oidcPrivateKey(), null, ['alg' => 'RS256', 'use' => 'sig'])->jsonSerialize(),
    ],
]);

it('rejects an empty, non-string, or unmatched kid even with a single-key jwks', function (mixed $kid) {
    expect(fn () => validateIdToken(signedPayload(idTokenPayload(), [
        'alg' => 'RS256',
        'typ' => 'JWT',
        'kid' => $kid,
    ])))->toThrow(InvalidSignature::class);
})->with([
    'empty kid' => '',
    'null kid' => null,
    'numeric kid' => 42,
    'unmatched kid' => 'other-key',
]);

it('accepts an id token with several audiences and a matching authorized party', function () {
    $claims = validateIdToken(oidcIdToken([
        'nonce' => 'nonce-1',
        'aud' => ['gatekeep-client', 'other-client', 15],
        'azp' => 'gatekeep-client',
        'nbf' => time() - 10,
    ]));

    expect($claims['azp'])->toBe('gatekeep-client');
});

it('rejects an id token before it looks at the signature', function (string $token) {
    expect(fn () => validateIdToken($token))->toThrow(InvalidSignature::class);
})->with([
    'too long' => str_repeat('a', 16385),
    'too few parts' => 'only-one-part',
    'header is not json' => oidcBase64Url('not-json').'.'.oidcBase64Url('{}').'.sig',
    'header is a list' => oidcBase64Url('[1,2]').'.'.oidcBase64Url('{}').'.sig',
    'critical header' => unsignedHeader(['alg' => 'RS256', 'crit' => ['bork'], 'kid' => 'key-1']),
    'unencoded payload' => unsignedHeader(['alg' => 'RS256', 'b64' => false, 'kid' => 'key-1']),
    'header is not base64' => '!!!!.'.oidcBase64Url('{}').'.sig',
]);

it('rejects an id token whose key cannot be selected', function (array $jwks) {
    Http::fake([
        'https://idp.acme.test/jwks' => Http::response($jwks),
    ]);

    expect(fn () => validateIdToken(unsignedHeader(['alg' => 'RS256', 'kid' => 'key-1'])))
        ->toThrow(InvalidSignature::class);
})->with([
    'missing type' => [['keys' => [['kid' => 'key-1']]]],
    'unreadable key' => [['keys' => [['kty' => 'RSA', 'kid' => 'key-1']]]],
    'different kid' => [oidcJwks('other-key')],
]);

it('rejects a signed id token whose claims are not an object', function (string $payload) {
    expect(fn () => validateIdToken(signedPayload($payload)))->toThrow(InvalidSignature::class);
})->with([
    'list' => '[]',
    'text' => '"user"',
    'not json' => 'not-json',
]);

it('rejects a signed id token whose signature does not match', function () {
    $token = oidcIdToken(['nonce' => 'nonce-1']);
    $flipped = substr($token, 0, -1).(str_ends_with($token, 'a') ? 'b' : 'a');

    expect(fn () => validateIdToken($flipped))->toThrow(InvalidSignature::class);
});

it('rejects a signed id token with the wrong authorized party', function () {
    $token = oidcIdToken([
        'nonce' => 'nonce-1',
        'aud' => ['gatekeep-client', 'other-client'],
        'azp' => 'someone-else',
    ]);

    expect(fn () => validateIdToken($token))->toThrow(AudienceMismatch::class);
});

it('rejects a signed id token whose times or subject are unusable', function (array $claims, string $exception) {
    expect(fn () => validateIdToken(oidcIdToken($claims)))->toThrow($exception);
})->with([
    'expiry is not an integer' => [['nonce' => 'nonce-1', 'exp' => 'soon'], ExpiredAssertion::class],
    'not before is not an integer' => [['nonce' => 'nonce-1', 'nbf' => 'soon'], ExpiredAssertion::class],
    'not before is in the future' => [['nonce' => 'nonce-1', 'nbf' => time() + 10000], ExpiredAssertion::class],
    'subject is empty' => [['nonce' => 'nonce-1', 'sub' => ''], InvalidSignature::class],
]);

it('rejects the other allowed signature algorithms when the key does not verify them', function (string $algorithm) {
    expect(fn () => validateIdToken(unsignedHeader(['alg' => $algorithm, 'kid' => 'key-1'])))
        ->toThrow(InvalidSignature::class);
})->with([
    'RS384',
    'RS512',
    'ES256',
    'ES384',
    'ES512',
    'PS256',
    'PS384',
    'PS512',
]);

it('ignores a cached jwks document that is not a list of key objects', function (mixed $cached) {
    $uri = 'https://idp.acme.test/jwks';
    Cache::put('gatekeep.oidc.jwks.'.hash('sha256', $uri), $cached, 60);

    $keys = app(JwksCache::class)->get($uri);

    expect($keys)->not->toBeEmpty()
        ->and($keys[0]['kid'] ?? null)->toBe('key-1');
})->with([
    'list entry' => [[['kty', 'RSA']]],
    'numeric name' => [[[0 => 'extra', 'kty' => 'RSA', 'kid' => 'cached']]],
]);

function validateIdToken(string $token): array
{
    return app(IdTokenValidator::class)->validate(
        $token,
        'https://idp.acme.test/jwks',
        'https://idp.acme.test',
        'gatekeep-client',
        'nonce-1',
    );
}

/**
 * @param  array<string, mixed>  $header
 */
function unsignedHeader(array $header): string
{
    return oidcBase64Url((string) json_encode($header, JSON_THROW_ON_ERROR))
        .'.'.oidcBase64Url('{"sub":"user-1"}')
        .'.sig';
}

/**
 * @param  array<string, mixed>  $header
 */
function signedPayload(string $payload, array $header = []): string
{
    if ($header === []) {
        $header = [
            'alg' => 'RS256',
            'typ' => 'JWT',
            'kid' => 'key-1',
        ];
    }

    $jwk = (new JWKFactory)->fromKey(oidcPrivateKey(), null, [
        'alg' => 'RS256',
        'kid' => 'key-1',
        'use' => 'sig',
    ]);
    $jws = (new JWSBuilder(new AlgorithmManager([new RS256])))
        ->withPayload($payload)
        ->addSignature($jwk, $header)
        ->build();

    return (new CompactSerializer)->serialize($jws);
}

function idTokenPayload(): string
{
    $payload = json_encode([
        'iss' => 'https://idp.acme.test',
        'aud' => 'gatekeep-client',
        'sub' => 'user-1',
        'iat' => time(),
        'exp' => time() + 300,
        'nonce' => 'nonce-1',
    ], JSON_THROW_ON_ERROR);

    if (! is_string($payload)) {
        throw new RuntimeException('Unable to encode the OIDC test token.');
    }

    return $payload;
}
