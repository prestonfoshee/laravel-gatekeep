<?php

declare(strict_types=1);

use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Exceptions\StateMismatch;
use Gatekeep\Oidc\OidcClient;
use Gatekeep\Oidc\OidcDriver;
use Gatekeep\Oidc\OidcSession;
use Gatekeep\ValueObjects\LoginIntent;
use Illuminate\Http\Client\Request as HttpClientRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\URL;

beforeEach(function () {
    config()->set('app.url', 'http://localhost');
    URL::forceRootUrl('http://localhost');
    Cache::flush();
});

it('omits pkce parameters on redirect and token exchange when use_pkce is false', function () {
    config()->set('gatekeep.oidc.use_pkce', false);
    $connection = oidcConnection();

    fakeOidc(fn (HttpClientRequest $request) => oidcHttp($request));

    $redirect = app(OidcDriver::class)->redirect($connection, new LoginIntent(returnTo: '/account'));
    $location = (string) $redirect->headers->get('Location');
    $transaction = session(OidcSession::transaction($connection->id));

    expect($location)->toStartWith('https://idp.acme.test/authorize?')
        ->and(queryValue($location, 'code_challenge'))->toBeNull()
        ->and(queryValue($location, 'code_challenge_method'))->toBeNull()
        ->and($transaction)->toBeArray()
        ->and(array_key_exists('code_verifier', $transaction))->toBeTrue()
        ->and($transaction['code_verifier'])->toBeNull();

    $token = oidcIdToken([
        'nonce' => $transaction['nonce'],
        'email' => 'alice@acme.com',
    ]);
    $tokenRequest = null;

    fakeOidc(function (HttpClientRequest $request) use ($token, &$tokenRequest) {
        $path = parse_url($request->url(), PHP_URL_PATH);

        if (is_string($path) && str_ends_with($path, '/token')) {
            $tokenRequest = $request->data();
        }

        return oidcHttp($request, ['id_token' => $token]);
    });

    $callback = Request::create(route('gatekeep.oidc.callback', $connection), 'GET', [
        'state' => $transaction['state'],
        'code' => 'auth-code',
    ]);

    $user = app(OidcDriver::class)->handleCallback($connection, $callback);

    expect($user->email)->toBe('alice@acme.com')
        ->and($tokenRequest)->toBeArray()
        ->and(array_key_exists('code_verifier', $tokenRequest))->toBeFalse();
});

it('rejects a callback transaction missing code_verifier when use_pkce is enabled', function () {
    config()->set('gatekeep.oidc.use_pkce', true);
    $connection = oidcConnection();

    session()->put(OidcSession::transaction($connection->id), [
        'state' => 'state-1',
        'nonce' => 'nonce-1',
        'code_verifier' => null,
    ]);

    fakeOidc(fn () => Http::response('', 500));

    $callback = Request::create(route('gatekeep.oidc.callback', $connection), 'GET', [
        'state' => 'state-1',
        'code' => 'auth-code',
    ]);

    expect(fn () => app(OidcDriver::class)->handleCallback($connection, $callback))
        ->toThrow(StateMismatch::class);

    Http::assertNothingSent();
});

it('rejects a provider error parameter without making outbound http calls', function () {
    $connection = oidcConnection();

    session()->put(OidcSession::transaction($connection->id), [
        'state' => 'state-1',
        'nonce' => 'nonce-1',
        'code_verifier' => 'verifier-1',
    ]);

    fakeOidc(fn () => Http::response('', 500));

    $callback = Request::create(route('gatekeep.oidc.callback', $connection), 'GET', [
        'state' => 'state-1',
        'error' => 'access_denied',
    ]);

    expect(fn () => app(OidcDriver::class)->handleCallback($connection, $callback))
        ->toThrow(SsoException::class, 'The identity provider rejected the login.');

    Http::assertNothingSent();
});

it('rejects missing, empty, oversized, or whitespace authorization codes without outbound http calls', function (array $query) {
    $connection = oidcConnection();

    session()->put(OidcSession::transaction($connection->id), [
        'state' => 'state-1',
        'nonce' => 'nonce-1',
        'code_verifier' => 'verifier-1',
    ]);

    fakeOidc(fn () => Http::response('', 500));

    $callback = Request::create(route('gatekeep.oidc.callback', $connection), 'GET', array_merge([
        'state' => 'state-1',
    ], $query));

    expect(fn () => app(OidcDriver::class)->handleCallback($connection, $callback))
        ->toThrow(SsoException::class, 'The OIDC callback did not include an authorization code.');

    Http::assertNothingSent();
})->with([
    'missing code' => [[]],
    'empty code' => [['code' => '']],
    'oversized code (2049 chars)' => [['code' => str_repeat('a', 2049)]],
    'code containing space' => [['code' => 'abc def']],
    'code containing newline' => [['code' => "abc\ndef"]],
]);

it('rejects missing, empty, or oversized email claims', function (array $claims) {
    $connection = oidcConnection();

    session()->put(OidcSession::transaction($connection->id), [
        'state' => 'state-1',
        'nonce' => 'nonce-1',
        'code_verifier' => 'verifier-1',
    ]);

    $discovery = oidcDiscovery();
    unset($discovery['userinfo_endpoint']);
    $token = oidcIdToken(array_merge(['nonce' => 'nonce-1'], $claims));

    fakeOidc(fn (HttpClientRequest $request) => oidcHttp($request, [
        'discovery' => $discovery,
        'id_token' => $token,
    ]));

    $callback = Request::create(route('gatekeep.oidc.callback', $connection), 'GET', [
        'state' => 'state-1',
        'code' => 'auth-code',
    ]);

    expect(fn () => app(OidcDriver::class)->handleCallback($connection, $callback))
        ->toThrow(SsoException::class, 'The identity provider did not return an email address.');
})->with([
    'missing email claim' => [[]],
    'empty email claim' => [['email' => '']],
    'oversized email claim (256 chars)' => [['email' => str_repeat('a', 247).'@acme.com']],
]);

it('enforces profile group count and field length bounds', function () {
    $connection = oidcConnection();
    $discovery = oidcDiscovery();
    unset($discovery['userinfo_endpoint']);

    $runCallback = function (array $claims) use ($connection, $discovery) {
        session()->put(OidcSession::transaction($connection->id), [
            'state' => 'state-1',
            'nonce' => 'nonce-1',
            'code_verifier' => 'verifier-1',
        ]);

        $token = oidcIdToken(array_merge([
            'nonce' => 'nonce-1',
            'email' => 'alice@acme.com',
        ], $claims));

        fakeOidc(fn (HttpClientRequest $request) => oidcHttp($request, [
            'discovery' => $discovery,
            'id_token' => $token,
        ]));

        $callback = Request::create(route('gatekeep.oidc.callback', $connection), 'GET', [
            'state' => 'state-1',
            'code' => 'auth-code',
        ]);

        return app(OidcDriver::class)->handleCallback($connection, $callback);
    };

    $hundredGroups = array_map(fn (int $i): string => 'group-'.$i, range(1, 100));
    $userWithMaxGroups = $runCallback(['groups' => $hundredGroups]);
    expect($userWithMaxGroups->groups)->toHaveCount(100);

    $hundredOneGroups = array_map(fn (int $i): string => 'group-'.$i, range(1, 101));
    expect(fn () => $runCallback(['groups' => $hundredOneGroups]))
        ->toThrow(SsoException::class, 'The identity provider returned a profile that cannot be stored.');

    expect(fn () => $runCallback(['given_name' => str_repeat('a', 256)]))
        ->toThrow(SsoException::class, 'The identity provider returned a profile that cannot be stored.');

    expect(fn () => $runCallback(['family_name' => str_repeat('b', 256)]))
        ->toThrow(SsoException::class, 'The identity provider returned a profile that cannot be stored.');

    expect(fn () => $runCallback(['groups' => [str_repeat('g', 256)]]))
        ->toThrow(SsoException::class, 'The identity provider returned a profile that cannot be stored.');

    expect(fn () => $runCallback(['sub' => str_repeat('s', 256)]))
        ->toThrow(InvalidSignature::class);

    $userWithMaxJti = $runCallback(['jti' => str_repeat('j', 1024)]);
    expect($userWithMaxJti->email)->toBe('alice@acme.com');

    expect(fn () => $runCallback(['jti' => str_repeat('k', 1025)]))
        ->toThrow(InvalidSignature::class);
});

it('rejects non-2xx userinfo responses', function (int $status) {
    fakeOidc(fn () => Http::response(['error' => 'failed'], $status));

    expect(fn () => app(OidcClient::class)->userinfo('https://idp.acme.test/userinfo', 'access-token'))
        ->toThrow(SsoException::class, 'The OpenID provider could not be reached.');
})->with([
    'unauthorized (401)' => 401,
    'server error (500)' => 500,
]);

it('rejects oversized userinfo responses', function () {
    fakeOidc(fn () => Http::response(str_repeat('x', 262145), 200));

    expect(fn () => app(OidcClient::class)->userinfo('https://idp.acme.test/userinfo', 'access-token'))
        ->toThrow(SsoException::class, 'The OpenID provider response is too large.');
});

it('rejects non-object json userinfo responses', function (string $body) {
    fakeOidc(fn () => Http::response($body, 200));

    expect(fn () => app(OidcClient::class)->userinfo('https://idp.acme.test/userinfo', 'access-token'))
        ->toThrow(SsoException::class, 'The OpenID provider response is invalid.');
})->with([
    'json list' => '[1, 2]',
    'json scalar' => '"string"',
    'invalid json' => 'not-json',
]);

it('rejects private, loopback, link-local, backslash, and blocked hostname urls in discover and userinfo', function (string $url) {
    fakeOidc(fn () => Http::response('', 200));
    $client = app(OidcClient::class);

    expect(fn () => $client->discover($url))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');
    expect(fn () => $client->userinfo($url, 'access-token'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');

    Http::assertNothingSent();
})->with([
    'ipv4 loopback' => 'https://127.0.0.1/userinfo',
    'ipv4 private 10/8' => 'https://10.0.0.1/userinfo',
    'ipv4 private 172.16/12' => 'https://172.16.0.1/userinfo',
    'ipv4 private 192.168/16' => 'https://192.168.1.1/userinfo',
    'ipv4 link-local metadata' => 'https://169.254.169.254/latest/meta-data',
    'ipv6 loopback' => 'https://[::1]/userinfo',
    'ipv6 unique-local fc00' => 'https://[fc00::1]/userinfo',
    'ipv6 unique-local fd00' => 'https://[fd00::1]/userinfo',
    'ipv6 link-local fe80' => 'https://[fe80::1]/userinfo',
    'backslash in host' => 'https://idp.example.test\\evil',
    'backslash in path' => 'https://idp.example.test/a\\b',
    'localhost.localdomain' => 'https://localhost.localdomain',
    'metadata.google.internal' => 'https://metadata.google.internal',
]);
