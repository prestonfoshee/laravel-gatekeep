<?php

declare(strict_types=1);

use Gatekeep\Contracts\HostResolver;
use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Oidc\OidcClient;
use Gatekeep\Tests\Support\StaticHostResolver;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response as Psr7Response;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Psr\Http\Message\StreamInterface;

beforeEach(function () {
    Cache::flush();
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1'],
    ]));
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

it('rejects hostnames resolving to non-public addresses across discovery, token, jwks, and userinfo', function (array $addresses) {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'private.example.test' => $addresses,
    ]));
    Http::fake();
    $client = app(OidcClient::class);

    expect(fn () => $client->discover('https://private.example.test'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');
    expect(fn () => $client->exchangeCode(
        'https://private.example.test/token',
        'client',
        'secret',
        'code',
        'https://app.test/callback',
        'verifier',
    ))->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');
    expect(fn () => $client->jwks('https://private.example.test/jwks'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');
    expect(fn () => $client->userinfo('https://private.example.test/userinfo', 'access-token'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');

    Http::assertNothingSent();
})->with([
    'loopback ipv4' => [['127.0.0.1']],
    'rfc1918 10/8' => [['10.0.0.1']],
    'link-local metadata' => [['169.254.169.254']],
    'cgnat alibaba metadata' => [['100.100.100.200']],
    'loopback ipv6' => [['::1']],
    'unique-local ipv6' => [['fc00::1']],
    'nat64 metadata ipv6' => [['64:ff9b::169.254.169.254']],
    'mixed public and private' => [['1.1.1.1', '10.0.0.1']],
    'unresolved host' => [[]],
]);

it('rejects a discovery document whose endpoint host resolves to a non-public ip', function (string $field) {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1'],
        'internal.example.test' => ['10.0.0.9'],
    ]));

    Http::fake([
        'https://idp.example.test/.well-known/openid-configuration' => Http::response(array_replace(
            discoveryDocument('https://idp.example.test'),
            [$field => 'https://internal.example.test/'.$field],
        )),
    ]);

    expect(fn () => app(OidcClient::class)->discover('https://idp.example.test'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');

    expect(Cache::get('gatekeep.oidc.discovery.'.hash('sha256', 'https://idp.example.test')))->toBeNull();
})->with([
    'authorization_endpoint',
    'token_endpoint',
    'jwks_uri',
    'userinfo_endpoint',
]);

it('pins resolved ipv4 and ipv6 addresses with CURLOPT_RESOLVE on every oidc request', function () {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1', '2001:4860:4860::8888'],
    ]));
    $recorded = [];

    Http::fake(function ($request, array $options) use (&$recorded) {
        $path = (string) parse_url($request->url(), PHP_URL_PATH);
        $recorded[$path] = $options['curl'][CURLOPT_RESOLVE] ?? null;

        return match ($path) {
            '/.well-known/openid-configuration' => Http::response(discoveryDocument('https://idp.example.test:8443')),
            '/token' => Http::response(['id_token' => 'header.payload.sig', 'access_token' => 'tok']),
            '/jwks' => Http::response(['keys' => []]),
            '/userinfo' => Http::response(['sub' => 'user-1']),
            default => Http::response('', 404),
        };
    });

    $expected = [
        'idp.example.test:8443:1.1.1.1',
        'idp.example.test:8443:[2001:4860:4860::8888]',
    ];

    $client = app(OidcClient::class);
    $client->discover('https://idp.example.test:8443');
    $client->exchangeCode('https://idp.example.test:8443/token', 'c', 's', 'code', 'https://app.test/cb', null);
    $client->jwks('https://idp.example.test:8443/jwks');
    $client->userinfo('https://idp.example.test:8443/userinfo', 'tok');

    expect($recorded)->toBe([
        '/.well-known/openid-configuration' => $expected,
        '/token' => $expected,
        '/jwks' => $expected,
        '/userinfo' => $expected,
    ]);
});

it('re-validates and pins oidc redirects up to three hops', function () {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1'],
        'cdn.example.test' => ['8.8.8.8'],
    ]));
    $recorded = [];

    Http::fake(function ($request, array $options) use (&$recorded) {
        $recorded[$request->url()] = $options['curl'][CURLOPT_RESOLVE] ?? null;

        if ($request->url() === 'https://idp.example.test/.well-known/openid-configuration') {
            return Http::response('', 302, ['Location' => 'https://cdn.example.test/openid-configuration']);
        }

        if ($request->url() === 'https://cdn.example.test/openid-configuration') {
            return Http::response(discoveryDocument('https://idp.example.test'));
        }

        return Http::response('', 404);
    });

    $document = app(OidcClient::class)->discover('https://idp.example.test');

    expect($document->issuer)->toBe('https://idp.example.test')
        ->and($recorded)->toBe([
            'https://idp.example.test/.well-known/openid-configuration' => ['idp.example.test:443:1.1.1.1'],
            'https://cdn.example.test/openid-configuration' => ['cdn.example.test:443:8.8.8.8'],
        ]);
});

it('blocks redirects to private ips, plain http, loops, and empty locations on unauthenticated oidc requests', function (string $location) {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1'],
        'internal.example.test' => ['10.0.0.5'],
    ]));

    Http::fake([
        'https://idp.example.test/*' => Http::response('', 302, ['Location' => $location]),
        'https://169.254.169.254/*' => Http::response('leaked', 200),
        'https://internal.example.test/*' => Http::response('leaked', 200),
        'http://idp.example.test/*' => Http::response('leaked', 200),
    ]);

    expect(fn () => app(OidcClient::class)->jwks('https://idp.example.test/jwks'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');

    Http::assertSentCount(1);
})->with([
    'link-local literal' => 'https://169.254.169.254/latest/meta-data',
    'private dns target' => 'https://internal.example.test/jwks',
    'plain http downgrade' => 'http://idp.example.test/jwks',
    'empty location' => '',
    'self redirect loop' => 'https://idp.example.test/jwks',
]);

it('rejects redirects on token exchange so client_secret, code, and code_verifier are never forwarded', function (int $status, string $location) {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1'],
        'attacker.example.test' => ['8.8.8.8'],
    ]));

    Http::fake([
        'https://idp.example.test/token' => Http::response('', $status, ['Location' => $location]),
        'https://idp.example.test/v2/token' => Http::response(['id_token' => 'leaked', 'access_token' => 'tok'], 200),
        'https://attacker.example.test/*' => Http::response(['id_token' => 'leaked', 'access_token' => 'tok'], 200),
    ]);

    expect(fn () => app(OidcClient::class)->exchangeCode(
        'https://idp.example.test/token',
        'client-id',
        'super-secret',
        'auth-code-123',
        'https://app.test/callback',
        'pkce-verifier-456',
    ))->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');

    Http::assertSentCount(1);
    Http::assertNotSent(fn ($request): bool => str_contains($request->url(), 'attacker.example.test') || str_contains($request->url(), '/v2/token'));
})->with([
    'cross-origin 301' => [301, 'https://attacker.example.test/steal'],
    'cross-origin 302' => [302, 'https://attacker.example.test/steal'],
    'cross-origin 303' => [303, 'https://attacker.example.test/steal'],
    'cross-origin 307' => [307, 'https://attacker.example.test/steal'],
    'cross-origin 308' => [308, 'https://attacker.example.test/steal'],
    'same-origin 302' => [302, 'https://idp.example.test/v2/token'],
    'same-origin 307' => [307, 'https://idp.example.test/v2/token'],
]);

it('rejects cross-origin redirects on userinfo so bearer tokens are never forwarded to another host or port', function (int $status, string $location) {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1'],
        'attacker.example.test' => ['8.8.8.8'],
    ]));

    Http::fake([
        'https://idp.example.test/userinfo' => Http::response('', $status, ['Location' => $location]),
        'https://attacker.example.test/*' => Http::response(['sub' => 'leaked'], 200),
        'https://idp.example.test:8443/*' => Http::response(['sub' => 'leaked'], 200),
    ]);

    expect(fn () => app(OidcClient::class)->userinfo('https://idp.example.test/userinfo', 'secret-bearer-token'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');

    Http::assertSentCount(1);
    Http::assertNotSent(fn ($request): bool => str_contains($request->url(), 'attacker.example.test') || str_contains($request->url(), ':8443'));
})->with([
    'different host 301' => [301, 'https://attacker.example.test/userinfo'],
    'different host 302' => [302, 'https://attacker.example.test/userinfo'],
    'different host 303' => [303, 'https://attacker.example.test/userinfo'],
    'different host 307' => [307, 'https://attacker.example.test/userinfo'],
    'different host 308' => [308, 'https://attacker.example.test/userinfo'],
    'different port 302' => [302, 'https://idp.example.test:8443/userinfo'],
    'plain http downgrade' => [302, 'http://idp.example.test/userinfo'],
]);

it('follows same-origin redirects on userinfo with pinned dns', function () {
    $recorded = [];

    Http::fake(function ($request, array $options) use (&$recorded) {
        $recorded[$request->url()] = [
            'resolve' => $options['curl'][CURLOPT_RESOLVE] ?? null,
            'auth' => $request->header('Authorization'),
        ];

        if ($request->url() === 'https://idp.example.test/userinfo') {
            return Http::response('', 302, ['Location' => '/v2/userinfo']);
        }

        return Http::response(['sub' => 'user-1']);
    });

    expect(app(OidcClient::class)->userinfo('https://idp.example.test/userinfo', 'tok-123'))
        ->toBe(['sub' => 'user-1'])
        ->and($recorded)->toBe([
            'https://idp.example.test/userinfo' => [
                'resolve' => ['idp.example.test:443:1.1.1.1'],
                'auth' => ['Bearer tok-123'],
            ],
            'https://idp.example.test/v2/userinfo' => [
                'resolve' => ['idp.example.test:443:1.1.1.1'],
                'auth' => ['Bearer tok-123'],
            ],
        ]);
});

it('does not follow non-redirect 3xx statuses such as 300 or 304', function (int $status) {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1'],
        'cdn.example.test' => ['8.8.8.8'],
    ]));

    Http::fake([
        'https://idp.example.test/jwks' => Http::response('', $status, ['Location' => 'https://cdn.example.test/jwks']),
        'https://cdn.example.test/*' => Http::response(['keys' => []], 200),
    ]);

    expect(fn () => app(OidcClient::class)->jwks('https://idp.example.test/jwks'))
        ->toThrow(SsoException::class, 'The OpenID provider could not be reached.');

    Http::assertSentCount(1);
})->with([
    'multiple choices 300' => 300,
    'not modified 304' => 304,
]);

it('stops following oidc redirects after three hops', function () {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'a.example.test' => ['1.1.1.1'],
        'b.example.test' => ['1.0.0.1'],
        'c.example.test' => ['8.8.4.4'],
        'd.example.test' => ['8.8.8.8'],
        'e.example.test' => ['9.9.9.9'],
    ]));

    Http::fake([
        'https://a.example.test/*' => Http::response('', 302, ['Location' => 'https://b.example.test/jwks']),
        'https://b.example.test/*' => Http::response('', 302, ['Location' => 'https://c.example.test/jwks']),
        'https://c.example.test/*' => Http::response('', 302, ['Location' => 'https://d.example.test/jwks']),
        'https://d.example.test/*' => Http::response('', 302, ['Location' => 'https://e.example.test/jwks']),
        'https://e.example.test/*' => Http::response(['keys' => []], 200),
    ]);

    expect(fn () => app(OidcClient::class)->jwks('https://a.example.test/jwks'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');

    Http::assertNotSent(fn ($request): bool => str_contains($request->url(), 'e.example.test'));
});

it('permits private-ip oidc calls only for hosts allowlisted in gatekeep.outbound.allowed_private_hosts', function () {
    config()->set('gatekeep.outbound.allowed_private_hosts', ['KEYCLOAK.TEST']);
    app()->instance(HostResolver::class, new StaticHostResolver([
        'keycloak.test' => ['127.0.0.1'],
        'other.internal' => ['10.0.0.5'],
    ]));

    Http::fake([
        'https://keycloak.test:8443/.well-known/openid-configuration' => Http::response(
            discoveryDocument('https://keycloak.test:8443'),
        ),
        'https://keycloak.test:8443/token' => Http::response(['id_token' => 'a.b.c', 'access_token' => 'tok']),
        'https://keycloak.test:8443/jwks' => Http::response(['keys' => []]),
        'https://keycloak.test:8443/userinfo' => Http::response(['sub' => 'user-1']),
    ]);

    $client = app(OidcClient::class);
    $document = $client->discover('https://keycloak.test:8443');

    expect($document->issuer)->toBe('https://keycloak.test:8443')
        ->and($client->exchangeCode($document->tokenEndpoint, 'c', 's', 'code', 'https://app.test/cb', null)['id_token'])
        ->toBe('a.b.c')
        ->and($client->jwks($document->jwksUri))->toBe([])
        ->and($client->userinfo('https://keycloak.test:8443/userinfo', 'tok'))->toBe(['sub' => 'user-1']);

    expect(fn () => $client->discover('http://keycloak.test:8443'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');
    expect(fn () => $client->discover('https://other.internal'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');
});

it('enforces max response bytes via content-length and chunked stream reading without buffering unbounded streams', function () {
    Http::fake([
        'https://idp.example.test/content-length' => Http::response('{}', 200, ['Content-Length' => '262145']),
    ]);

    expect(fn () => app(OidcClient::class)->userinfo('https://idp.example.test/content-length', 'tok'))
        ->toThrow(SsoException::class, 'The OpenID provider response is too large.');

    $chunksRead = 0;
    $unboundedStream = new class($chunksRead) implements StreamInterface
    {
        private int $readCount = 0;

        public function __construct(private int &$chunksRead) {}

        public function __toString(): string
        {
            throw new RuntimeException('Unbounded stream must not be buffered with __toString().');
        }

        public function close(): void {}

        public function detach()
        {
            return null;
        }

        public function getSize(): ?int
        {
            return null;
        }

        public function tell(): int
        {
            return $this->readCount * 8192;
        }

        public function eof(): bool
        {
            return false;
        }

        public function isSeekable(): bool
        {
            return false;
        }

        public function seek(int $offset, int $whence = SEEK_SET): void {}

        public function rewind(): void {}

        public function isWritable(): bool
        {
            return false;
        }

        public function write(string $string): int
        {
            return 0;
        }

        public function isReadable(): bool
        {
            return true;
        }

        public function read(int $length): string
        {
            $this->readCount++;
            $this->chunksRead++;

            return str_repeat('a', $length);
        }

        public function getContents(): string
        {
            throw new RuntimeException('Unbounded stream must not be buffered with getContents().');
        }

        public function getMetadata(?string $key = null)
        {
            return $key === null ? [] : null;
        }
    };

    Http::swap(new Factory);
    Http::preventStrayRequests();
    Http::fake([
        'https://idp.example.test/stream' => fn () => Create::promiseFor(
            new Psr7Response(200, ['Content-Type' => 'application/json'], $unboundedStream),
        ),
    ]);

    expect(fn () => app(OidcClient::class)->userinfo('https://idp.example.test/stream', 'tok'))
        ->toThrow(SsoException::class, 'The OpenID provider response is too large.');

    // 262144 / 8192 = 32 chunks, so reading stops on the 33rd chunk.
    expect($chunksRead)->toBe(33);
});

it('caches discovery documents per issuer within the configured ttl', function () {
    Http::fake([
        'https://idp.example.test/.well-known/openid-configuration' => Http::response(
            discoveryDocument('https://idp.example.test'),
        ),
    ]);

    $client = app(OidcClient::class);
    $first = $client->discover('https://idp.example.test');
    $second = $client->discover('https://idp.example.test/');

    expect($first)->toEqual($second);
    Http::assertSentCount(1);
});

it('bypasses and refreshes the discovery cache when fresh is true', function () {
    Http::fake([
        'https://idp.example.test/.well-known/openid-configuration' => Http::sequence()
            ->push(discoveryDocument('https://idp.example.test'))
            ->push([
                'issuer' => 'https://idp.example.test',
                'authorization_endpoint' => 'https://idp.example.test/v2/authorize',
                'token_endpoint' => 'https://idp.example.test/v2/token',
                'jwks_uri' => 'https://idp.example.test/v2/jwks',
            ]),
    ]);

    $client = app(OidcClient::class);
    $cached = $client->discover('https://idp.example.test');
    $refreshed = $client->discover('https://idp.example.test', fresh: true);
    $afterRefresh = $client->discover('https://idp.example.test');

    expect($cached->authorizationEndpoint)->toBe('https://idp.example.test/authorize')
        ->and($refreshed->authorizationEndpoint)->toBe('https://idp.example.test/v2/authorize')
        ->and($afterRefresh)->toEqual($refreshed);
    Http::assertSentCount(2);
});

it('disables discovery caching when gatekeep.oidc.discovery_cache_seconds is zero', function () {
    config()->set('gatekeep.oidc.discovery_cache_seconds', 0);

    Http::fake([
        'https://idp.example.test/.well-known/openid-configuration' => Http::response(
            discoveryDocument('https://idp.example.test'),
        ),
    ]);

    $client = app(OidcClient::class);
    $client->discover('https://idp.example.test');
    $client->discover('https://idp.example.test');

    Http::assertSentCount(2);
    expect(Cache::get('gatekeep.oidc.discovery.'.hash('sha256', 'https://idp.example.test')))->toBeNull();
});

it('ignores a corrupted or tampered cached discovery entry and fetches fresh metadata', function (mixed $corrupted) {
    Cache::put('gatekeep.oidc.discovery.'.hash('sha256', 'https://idp.example.test'), $corrupted, 60);

    Http::fake([
        'https://idp.example.test/.well-known/openid-configuration' => Http::response(
            discoveryDocument('https://idp.example.test'),
        ),
    ]);

    $document = app(OidcClient::class)->discover('https://idp.example.test');

    expect($document->issuer)->toBe('https://idp.example.test')
        ->and($document->authorizationEndpoint)->toBe('https://idp.example.test/authorize');
    Http::assertSentCount(1);
})->with([
    'non-array' => 'invalid',
    'missing fields' => [['issuer' => 'https://idp.example.test']],
    'invalid userinfo type' => [[
        'issuer' => 'https://idp.example.test',
        'authorization_endpoint' => 'https://idp.example.test/authorize',
        'token_endpoint' => 'https://idp.example.test/token',
        'jwks_uri' => 'https://idp.example.test/jwks',
        'userinfo_endpoint' => '',
    ]],
    'non-https authorization endpoint' => [[
        'issuer' => 'https://idp.example.test',
        'authorization_endpoint' => 'http://evil.example.test/authorize',
        'token_endpoint' => 'https://idp.example.test/token',
        'jwks_uri' => 'https://idp.example.test/jwks',
    ]],
    'javascript authorization endpoint' => [[
        'issuer' => 'https://idp.example.test',
        'authorization_endpoint' => 'javascript:alert(1)',
        'token_endpoint' => 'https://idp.example.test/token',
        'jwks_uri' => 'https://idp.example.test/jwks',
    ]],
    'private ip authorization endpoint' => [[
        'issuer' => 'https://idp.example.test',
        'authorization_endpoint' => 'https://127.0.0.1/authorize',
        'token_endpoint' => 'https://idp.example.test/token',
        'jwks_uri' => 'https://idp.example.test/jwks',
    ]],
    'localhost token endpoint' => [[
        'issuer' => 'https://idp.example.test',
        'authorization_endpoint' => 'https://idp.example.test/authorize',
        'token_endpoint' => 'https://localhost/token',
        'jwks_uri' => 'https://idp.example.test/jwks',
    ]],
    'non-https userinfo endpoint' => [[
        'issuer' => 'https://idp.example.test',
        'authorization_endpoint' => 'https://idp.example.test/authorize',
        'token_endpoint' => 'https://idp.example.test/token',
        'jwks_uri' => 'https://idp.example.test/jwks',
        'userinfo_endpoint' => 'http://idp.example.test/userinfo',
    ]],
    'mismatched issuer' => [[
        'issuer' => 'https://evil.example.test',
        'authorization_endpoint' => 'https://evil.example.test/authorize',
        'token_endpoint' => 'https://evil.example.test/token',
        'jwks_uri' => 'https://evil.example.test/jwks',
    ]],
    'invalid private_hosts field' => [[
        'issuer' => 'https://idp.example.test',
        'authorization_endpoint' => 'https://idp.example.test/authorize',
        'token_endpoint' => 'https://idp.example.test/token',
        'jwks_uri' => 'https://idp.example.test/jwks',
        'private_hosts' => 'not-an-array',
    ]],
]);

it('invalidates cached discovery documents when allowed_private_hosts is revoked', function () {
    config()->set('gatekeep.outbound.allowed_private_hosts', ['keycloak.test']);
    app()->instance(HostResolver::class, new StaticHostResolver([
        'keycloak.test' => ['127.0.0.1'],
    ]));

    Http::fake([
        'https://keycloak.test:8443/.well-known/openid-configuration' => Http::response(
            discoveryDocument('https://keycloak.test:8443'),
        ),
    ]);

    $client = app(OidcClient::class);
    $first = $client->discover('https://keycloak.test:8443');
    $second = $client->discover('https://keycloak.test:8443');

    expect($first)->toEqual($second);
    Http::assertSentCount(1);

    config()->set('gatekeep.outbound.allowed_private_hosts', []);

    expect(fn () => $client->discover('https://keycloak.test:8443'))
        ->toThrow(SsoException::class, 'The OpenID provider URL is not allowed.');

    Http::assertSentCount(1);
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
