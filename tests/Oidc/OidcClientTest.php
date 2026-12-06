<?php

declare(strict_types=1);

use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Oidc\OidcClient;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;

beforeEach(function () {
    Http::preventStrayRequests();
});

it('discovers a provider published on a public address', function () {
    Http::fake([
        'https://8.8.8.8/*' => Http::response(discoveryDocument('https://8.8.8.8')),
    ]);

    $document = app(OidcClient::class)->discover('https://8.8.8.8');

    expect($document->issuer)->toBe('https://8.8.8.8')
        ->and($document->authorizationEndpoint)->toBe('https://8.8.8.8/authorize');
});

it('rejects an openid provider url that is not public https', function (string $issuer) {
    expect(fn () => app(OidcClient::class)->discover($issuer))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');
})->with([
    'whitespace' => 'https://idp.example.test/a b',
    'unparsed' => 'https://',
    'localhost' => 'https://localhost/realms/gatekeep',
    'plain http' => 'http://idp.example.test',
    'userinfo' => 'https://user:pass@idp.example.test',
    'fragment' => 'https://idp.example.test/path#fragment',
    'no letters' => 'https://123/realms/gatekeep',
]);

it('rejects a discovery document whose userinfo endpoint is not a string', function () {
    Http::fake([
        'https://idp.example.test/*' => Http::response(array_replace(discoveryDocument('https://idp.example.test'), [
            'userinfo_endpoint' => ['https://idp.example.test/userinfo'],
        ])),
    ]);

    expect(fn () => app(OidcClient::class)->discover('https://idp.example.test'))
        ->toThrow(SsoException::class, 'The OpenID provider response is invalid.');
});

it('rejects a discovery document that is missing an endpoint', function () {
    $document = discoveryDocument('https://idp.example.test');
    unset($document['authorization_endpoint']);
    Http::fake([
        'https://idp.example.test/*' => Http::response($document),
    ]);

    expect(fn () => app(OidcClient::class)->discover('https://idp.example.test'))
        ->toThrow(SsoException::class, 'The OpenID provider response is invalid.');
});

it('rejects discovery documents that are not a json object', function (mixed $body) {
    Http::fake([
        'https://idp.example.test/*' => Http::response($body),
    ]);

    expect(fn () => app(OidcClient::class)->discover('https://idp.example.test'))
        ->toThrow(SsoException::class);
})->with([
    'too large' => str_repeat('x', 262145),
    'not json' => 'not-json',
    'list' => '[1,2]',
]);

it('reports that the provider could not be reached', function () {
    Http::fake(function (): never {
        throw new ConnectionException('down');
    });
    $client = app(OidcClient::class);

    expect(fn () => $client->discover('https://idp.example.test'))
        ->toThrow(SsoException::class, 'The OpenID provider could not be reached.');
    expect(fn () => $client->exchangeCode(
        'https://idp.example.test/token',
        'client',
        'secret',
        'code',
        'https://app.test/callback',
        'verifier',
    ))->toThrow(SsoException::class, 'The OpenID provider could not be reached.');
    expect(fn () => $client->userinfo('https://idp.example.test/userinfo', 'access-token'))
        ->toThrow(SsoException::class, 'The OpenID provider could not be reached.');
});

it('rejects a token response that has no id token', function () {
    Http::fake([
        'https://idp.example.test/token' => Http::response(['access_token' => 'access']),
    ]);

    expect(fn () => app(OidcClient::class)->exchangeCode(
        'https://idp.example.test/token',
        'client',
        'secret',
        'code',
        'https://app.test/callback',
        null,
    ))->toThrow(InvalidSignature::class);
});

it('keeps only public signature keys from a jwks document', function () {
    Http::fake([
        'https://idp.example.test/jwks' => Http::response([
            'keys' => [
                'nope',
                ['kty' => 'oct', 'k' => 'secret'],
                ['kty' => 'RSA', 'n' => 'abc', 'e' => 'AQAB', 'd' => 'secret', 'kid' => 'private'],
                ['kty' => 'RSA', 'n' => 'abc', 'e' => 'AQAB', 'kid' => 'public'],
            ],
        ]),
    ]);

    expect(app(OidcClient::class)->jwks('https://idp.example.test/jwks'))->toBe([
        ['kty' => 'RSA', 'n' => 'abc', 'e' => 'AQAB', 'kid' => 'public'],
    ]);
});

it('rejects a jwks document that does not contain a key list', function () {
    Http::fake([
        'https://idp.example.test/jwks' => Http::response(['keys' => 'nope']),
    ]);

    expect(fn () => app(OidcClient::class)->jwks('https://idp.example.test/jwks'))
        ->toThrow(InvalidSignature::class);
});

/**
 * @return array<string, mixed>
 */
function discoveryDocument(string $issuer): array
{
    return [
        'issuer' => $issuer,
        'authorization_endpoint' => $issuer.'/authorize',
        'token_endpoint' => $issuer.'/token',
        'jwks_uri' => $issuer.'/jwks',
    ];
}
