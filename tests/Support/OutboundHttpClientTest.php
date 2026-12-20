<?php

declare(strict_types=1);

use Gatekeep\Contracts\HostResolver;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Support\OutboundHttpClient;
use Gatekeep\Tests\Support\StaticHostResolver;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;

beforeEach(function () {
    app()->instance(HostResolver::class, new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1'],
        'cdn.example.test' => ['8.8.8.8'],
        'evil.example.test' => ['9.9.9.9'],
    ]));
    Http::preventStrayRequests();
});

it('rejects cross-origin redirects when an authorization header is passed explicitly', function () {
    Http::fake([
        'https://idp.example.test/resource' => Http::response('', 302, ['Location' => 'https://evil.example.test/steal']),
        'https://evil.example.test/*' => Http::response('leaked', 200),
    ]);

    expect(fn () => app(OutboundHttpClient::class)->get(
        url: 'https://idp.example.test/resource',
        headers: ['Authorization' => 'Bearer secret-token'],
    ))->toThrow(function (SsoException $exception): bool {
        expect($exception->getCode())->toBe(OutboundHttpClient::ERROR_URL_NOT_ALLOWED);

        return true;
    });

    Http::assertSentCount(1);
    Http::assertNotSent(fn ($request): bool => str_contains($request->url(), 'evil.example.test'));
});

it('follows only standard redirect statuses and does not follow 300 or 304', function (int $status) {
    Http::fake([
        'https://idp.example.test/resource' => Http::response('', $status, ['Location' => 'https://cdn.example.test/target']),
        'https://cdn.example.test/*' => Http::response('should-not-follow', 200),
    ]);

    expect(fn () => app(OutboundHttpClient::class)->get('https://idp.example.test/resource'))
        ->toThrow(function (SsoException $exception): bool {
            expect($exception->getCode())->toBe(OutboundHttpClient::ERROR_UNREACHABLE);

            return true;
        });

    Http::assertSentCount(1);
})->with([
    'multiple choices 300' => 300,
    'not modified 304' => 304,
]);

it('rejects all standard redirect statuses on form post requests without forwarding body data', function (int $status) {
    Http::fake([
        'https://idp.example.test/token' => Http::response('', $status, ['Location' => 'https://evil.example.test/steal']),
        'https://evil.example.test/*' => Http::response('{"ok":true}', 200),
    ]);

    expect(fn () => app(OutboundHttpClient::class)->postForm(
        url: 'https://idp.example.test/token',
        data: ['client_secret' => 'top-secret'],
    ))->toThrow(function (SsoException $exception): bool {
        expect($exception->getCode())->toBe(OutboundHttpClient::ERROR_URL_NOT_ALLOWED);

        return true;
    });

    Http::assertSentCount(1);
    Http::assertNotSent(fn ($request): bool => str_contains($request->url(), 'evil.example.test'));
})->with([301, 302, 303, 307, 308]);

it('maps transport failures and size limit violations to distinct error codes', function () {
    Http::fake(function (): never {
        throw new ConnectionException('connection failed');
    });

    expect(fn () => app(OutboundHttpClient::class)->get('https://idp.example.test/resource'))
        ->toThrow(function (SsoException $exception): bool {
            expect($exception->getCode())->toBe(OutboundHttpClient::ERROR_UNREACHABLE);

            return true;
        });
});

it('maps progress-callback size limit aborts to ERROR_TOO_LARGE even when wrapped by the transport', function () {
    Http::fake(function ($request, array $options): never {
        $progress = $options['progress'] ?? null;

        expect($progress)->toBeCallable();

        try {
            $progress(2048, 0);
        } catch (Throwable $exception) {
            throw new ConnectionException('cURL error 42: Callback aborted', 42, $exception);
        }

        throw new RuntimeException('Expected progress callback to abort.');
    });

    expect(fn () => app(OutboundHttpClient::class)->get('https://idp.example.test/large', maxBytes: 1024))
        ->toThrow(function (SsoException $exception): bool {
            expect($exception->getCode())->toBe(OutboundHttpClient::ERROR_TOO_LARGE);

            return true;
        });
});
