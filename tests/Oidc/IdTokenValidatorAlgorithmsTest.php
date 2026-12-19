<?php

declare(strict_types=1);

use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Oidc\IdTokenValidator;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;

beforeEach(function () {
    Cache::flush();
});

it('validates an id token signed with ES256', function () {
    $jwk = (new JWKFactory)->ec('P-256', [
        'alg' => 'ES256',
        'kid' => 'ec-key-1',
        'use' => 'sig',
    ]);
    $publicJwk = $jwk->toPublic()->jsonSerialize();

    fakeOidc(fn () => Http::response(['keys' => [$publicJwk]]));

    $payload = json_encode([
        'iss' => 'https://idp.acme.test',
        'aud' => 'gatekeep-client',
        'sub' => 'ec-user-1',
        'email' => 'alice@acme.com',
        'nonce' => 'nonce-es256',
        'iat' => time(),
        'exp' => time() + 300,
    ], JSON_THROW_ON_ERROR);

    $jws = (new JWSBuilder(new AlgorithmManager([new ES256])))
        ->withPayload($payload)
        ->addSignature($jwk, ['alg' => 'ES256', 'typ' => 'JWT', 'kid' => 'ec-key-1'])
        ->build();
    $token = (new CompactSerializer)->serialize($jws);

    $claims = app(IdTokenValidator::class)->validate(
        $token,
        'https://idp.acme.test/jwks',
        'https://idp.acme.test',
        'gatekeep-client',
        'nonce-es256',
    );

    expect($claims['sub'])->toBe('ec-user-1')
        ->and($claims['email'])->toBe('alice@acme.com')
        ->and($claims['nonce'])->toBe('nonce-es256');
});

it('validates an id token signed with PS256', function () {
    $jwk = (new JWKFactory)->fromKey(oidcPrivateKey(), null, [
        'alg' => 'PS256',
        'kid' => 'ps-key-1',
        'use' => 'sig',
    ]);
    $publicJwk = $jwk->toPublic()->jsonSerialize();

    fakeOidc(fn () => Http::response(['keys' => [$publicJwk]]));

    $payload = json_encode([
        'iss' => 'https://idp.acme.test',
        'aud' => 'gatekeep-client',
        'sub' => 'ps-user-1',
        'email' => 'bob@acme.com',
        'nonce' => 'nonce-ps256',
        'iat' => time(),
        'exp' => time() + 300,
    ], JSON_THROW_ON_ERROR);

    $jws = (new JWSBuilder(new AlgorithmManager([new PS256])))
        ->withPayload($payload)
        ->addSignature($jwk, ['alg' => 'PS256', 'typ' => 'JWT', 'kid' => 'ps-key-1'])
        ->build();
    $token = (new CompactSerializer)->serialize($jws);

    $claims = app(IdTokenValidator::class)->validate(
        $token,
        'https://idp.acme.test/jwks',
        'https://idp.acme.test',
        'gatekeep-client',
        'nonce-ps256',
    );

    expect($claims['sub'])->toBe('ps-user-1')
        ->and($claims['email'])->toBe('bob@acme.com')
        ->and($claims['nonce'])->toBe('nonce-ps256');
});

it('rejects a tampered ES256 signature', function () {
    $jwk = (new JWKFactory)->ec('P-256', [
        'alg' => 'ES256',
        'kid' => 'ec-key-tamper',
        'use' => 'sig',
    ]);
    $publicJwk = $jwk->toPublic()->jsonSerialize();

    fakeOidc(fn () => Http::response(['keys' => [$publicJwk]]));

    $payload = json_encode([
        'iss' => 'https://idp.acme.test',
        'aud' => 'gatekeep-client',
        'sub' => 'ec-user-1',
        'nonce' => 'nonce-es256',
        'iat' => time(),
        'exp' => time() + 300,
    ], JSON_THROW_ON_ERROR);

    $jws = (new JWSBuilder(new AlgorithmManager([new ES256])))
        ->withPayload($payload)
        ->addSignature($jwk, ['alg' => 'ES256', 'typ' => 'JWT', 'kid' => 'ec-key-tamper'])
        ->build();
    $token = (new CompactSerializer)->serialize($jws);
    $tampered = substr($token, 0, -1).(str_ends_with($token, 'a') ? 'b' : 'a');

    expect(fn () => app(IdTokenValidator::class)->validate(
        $tampered,
        'https://idp.acme.test/jwks',
        'https://idp.acme.test',
        'gatekeep-client',
        'nonce-es256',
    ))->toThrow(InvalidSignature::class);
});

it('rejects a tampered PS256 signature', function () {
    $jwk = (new JWKFactory)->fromKey(oidcPrivateKey(), null, [
        'alg' => 'PS256',
        'kid' => 'ps-key-tamper',
        'use' => 'sig',
    ]);
    $publicJwk = $jwk->toPublic()->jsonSerialize();

    fakeOidc(fn () => Http::response(['keys' => [$publicJwk]]));

    $payload = json_encode([
        'iss' => 'https://idp.acme.test',
        'aud' => 'gatekeep-client',
        'sub' => 'ps-user-1',
        'nonce' => 'nonce-ps256',
        'iat' => time(),
        'exp' => time() + 300,
    ], JSON_THROW_ON_ERROR);

    $jws = (new JWSBuilder(new AlgorithmManager([new PS256])))
        ->withPayload($payload)
        ->addSignature($jwk, ['alg' => 'PS256', 'typ' => 'JWT', 'kid' => 'ps-key-tamper'])
        ->build();
    $token = (new CompactSerializer)->serialize($jws);
    $tampered = substr($token, 0, -1).(str_ends_with($token, 'a') ? 'b' : 'a');

    expect(fn () => app(IdTokenValidator::class)->validate(
        $tampered,
        'https://idp.acme.test/jwks',
        'https://idp.acme.test',
        'gatekeep-client',
        'nonce-ps256',
    ))->toThrow(InvalidSignature::class);
});

it('rejects ES256 token when jwks serves a different key or mismatched algorithm', function () {
    $signingKey = (new JWKFactory)->ec('P-256', [
        'alg' => 'ES256',
        'kid' => 'ec-key-mismatch',
        'use' => 'sig',
    ]);
    $otherEcKey = (new JWKFactory)->ec('P-256', [
        'alg' => 'ES256',
        'kid' => 'ec-key-mismatch',
        'use' => 'sig',
    ])->toPublic()->jsonSerialize();
    $rsaKey = (new JWKFactory)->fromKey(oidcPrivateKey(), null, [
        'alg' => 'RS256',
        'kid' => 'ec-key-mismatch',
        'use' => 'sig',
    ])->toPublic()->jsonSerialize();

    $payload = json_encode([
        'iss' => 'https://idp.acme.test',
        'aud' => 'gatekeep-client',
        'sub' => 'ec-user-1',
        'nonce' => 'nonce-es256',
        'iat' => time(),
        'exp' => time() + 300,
    ], JSON_THROW_ON_ERROR);

    $jws = (new JWSBuilder(new AlgorithmManager([new ES256])))
        ->withPayload($payload)
        ->addSignature($signingKey, ['alg' => 'ES256', 'typ' => 'JWT', 'kid' => 'ec-key-mismatch'])
        ->build();
    $token = (new CompactSerializer)->serialize($jws);

    fakeOidc(fn () => Http::response(['keys' => [$otherEcKey]]));

    expect(fn () => app(IdTokenValidator::class)->validate(
        $token,
        'https://idp.acme.test/jwks',
        'https://idp.acme.test',
        'gatekeep-client',
        'nonce-es256',
    ))->toThrow(InvalidSignature::class);

    Cache::flush();
    fakeOidc(fn () => Http::response(['keys' => [$rsaKey]]));

    expect(fn () => app(IdTokenValidator::class)->validate(
        $token,
        'https://idp.acme.test/jwks',
        'https://idp.acme.test',
        'gatekeep-client',
        'nonce-es256',
    ))->toThrow(InvalidSignature::class);
});

it('rejects PS256 token when jwks serves a mismatched algorithm or EC key', function () {
    $signingKey = (new JWKFactory)->fromKey(oidcPrivateKey(), null, [
        'alg' => 'PS256',
        'kid' => 'ps-key-mismatch',
        'use' => 'sig',
    ]);
    $rs256Key = (new JWKFactory)->fromKey(oidcPrivateKey(), null, [
        'alg' => 'RS256',
        'kid' => 'ps-key-mismatch',
        'use' => 'sig',
    ])->toPublic()->jsonSerialize();
    $ecKey = (new JWKFactory)->ec('P-256', [
        'alg' => 'ES256',
        'kid' => 'ps-key-mismatch',
        'use' => 'sig',
    ])->toPublic()->jsonSerialize();

    $payload = json_encode([
        'iss' => 'https://idp.acme.test',
        'aud' => 'gatekeep-client',
        'sub' => 'ps-user-1',
        'nonce' => 'nonce-ps256',
        'iat' => time(),
        'exp' => time() + 300,
    ], JSON_THROW_ON_ERROR);

    $jws = (new JWSBuilder(new AlgorithmManager([new PS256])))
        ->withPayload($payload)
        ->addSignature($signingKey, ['alg' => 'PS256', 'typ' => 'JWT', 'kid' => 'ps-key-mismatch'])
        ->build();
    $token = (new CompactSerializer)->serialize($jws);

    fakeOidc(fn () => Http::response(['keys' => [$rs256Key]]));

    expect(fn () => app(IdTokenValidator::class)->validate(
        $token,
        'https://idp.acme.test/jwks',
        'https://idp.acme.test',
        'gatekeep-client',
        'nonce-ps256',
    ))->toThrow(InvalidSignature::class);

    Cache::flush();
    fakeOidc(fn () => Http::response(['keys' => [$ecKey]]));

    expect(fn () => app(IdTokenValidator::class)->validate(
        $token,
        'https://idp.acme.test/jwks',
        'https://idp.acme.test',
        'gatekeep-client',
        'nonce-ps256',
    ))->toThrow(InvalidSignature::class);
});
