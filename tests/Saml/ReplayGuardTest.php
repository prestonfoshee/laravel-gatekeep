<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Gatekeep\Contracts\ReplayGuard;
use Gatekeep\Exceptions\ReplayDetected;
use Gatekeep\Models\ReplayCache;
use Gatekeep\Oidc\OidcDriver;
use Gatekeep\Oidc\OidcSession;
use Gatekeep\Replay\CacheReplayGuard;
use Gatekeep\Replay\DatabaseReplayGuard;
use Gatekeep\Saml\SamlDriver;
use Gatekeep\Saml\SamlSession;
use Gatekeep\Support\ReplayCacheKey;
use Gatekeep\Tests\Support\SamlResponseFactory;
use Illuminate\Http\Client\Request as HttpClientRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\URL;

afterEach(function () {
    config()->set('gatekeep.replay.store', 'database');
    app()->forgetInstance(ReplayGuard::class);
});

it('claims a message id once in the database until it expires', function () {
    $guard = new DatabaseReplayGuard;
    $expiresAt = CarbonImmutable::now()->addMinutes(5);

    expect($guard->claim('connection', 'assertion', $expiresAt))->toBeTrue()
        ->and($guard->claim('connection', 'assertion', $expiresAt))->toBeFalse()
        ->and($guard->claim('other-connection', 'assertion', $expiresAt))->toBeTrue()
        ->and(ReplayCache::query()->whereKey(ReplayCacheKey::make('connection', 'assertion'))->exists())->toBeTrue();
});

it('reclaims an expired database entry', function () {
    $guard = new DatabaseReplayGuard;
    $key = ReplayCacheKey::make('connection', 'old');

    ReplayCache::query()->create([
        'key' => $key,
        'expires_at' => CarbonImmutable::now()->subMinute(),
    ]);

    expect($guard->claim('connection', 'old', CarbonImmutable::now()->addMinute()))->toBeTrue()
        ->and(ReplayCache::query()->whereKey($key)->first()?->expires_at?->isFuture())->toBeTrue();
});

it('claims a message id once in the cache', function () {
    Cache::flush();
    $guard = new CacheReplayGuard;
    $expiresAt = CarbonImmutable::now()->addMinute();

    expect($guard->claim('connection', 'assertion', $expiresAt))->toBeTrue()
        ->and($guard->claim('connection', 'assertion', $expiresAt))->toBeFalse()
        ->and($guard->claim('connection', 'expired', CarbonImmutable::now()->subSecond()))->toBeFalse()
        ->and(Cache::has(ReplayCacheKey::make('connection', 'assertion')))->toBeTrue();
});

it('binds the replay guard from configuration', function () {
    expect(app(ReplayGuard::class))->toBeInstanceOf(DatabaseReplayGuard::class);

    config()->set('gatekeep.replay.store', 'cache');
    app()->forgetInstance(ReplayGuard::class);

    expect(app(ReplayGuard::class))->toBeInstanceOf(CacheReplayGuard::class);
});

it('accepts a first-time saml assertion inside clock skew and rejects replay under both replay stores', function (string $store) {
    Cache::flush();
    config()->set('app.url', 'http://localhost');
    config()->set('gatekeep.replay.store', $store);
    config()->set('gatekeep.saml.clock_skew_seconds', 120);
    URL::forceRootUrl('http://localhost');
    app()->forgetInstance(ReplayGuard::class);

    $connection = samlConnection();
    $requestId = '_skew-saml-'.$store;
    $now = time();
    $xml = SamlResponseFactory::xml(samlAssertionOptions($connection, $requestId, [
        'notBefore' => $now - 600,
        'notOnOrAfter' => $now - 60,
    ]));
    $request = Request::create(route('gatekeep.saml.acs', $connection), 'POST', [
        'SAMLResponse' => base64_encode($xml),
    ]);

    session()->put(SamlSession::requestId($connection->id), $requestId);
    $user = app(SamlDriver::class)->handleCallback($connection, $request);

    expect($user->email)->toBe('alice@acme.com');

    if ($store === 'database') {
        $this->artisan('gatekeep:prune')->assertSuccessful();

        $entry = ReplayCache::query()->first();

        expect($entry)->not->toBeNull()
            ->and($entry?->expires_at->greaterThan(CarbonImmutable::now()))->toBeTrue();
    }

    // Re-seed the AuthnRequest id to isolate the replay-guard check from InResponseTo consumption.
    session()->put(SamlSession::requestId($connection->id), $requestId);

    expect(fn () => app(SamlDriver::class)->handleCallback($connection, $request))
        ->toThrow(ReplayDetected::class);
})->with([
    'database' => 'database',
    'cache' => 'cache',
]);

it('accepts a first-time oidc id token inside clock skew and rejects replay under both replay stores', function (string $store) {
    Cache::flush();
    config()->set('app.url', 'http://localhost');
    config()->set('gatekeep.replay.store', $store);
    config()->set('gatekeep.oidc.clock_skew_seconds', 120);
    URL::forceRootUrl('http://localhost');
    app()->forgetInstance(ReplayGuard::class);

    $connection = oidcConnection();
    $now = time();
    $exp = $now - 60;
    $jti = 'skew-jti-'.$store;

    $runCallback = function (string $attempt) use ($connection, $exp, $jti) {
        $state = 'state-'.$attempt;
        $nonce = 'nonce-'.$attempt;

        session()->put(OidcSession::transaction($connection->id), [
            'state' => $state,
            'nonce' => $nonce,
            'code_verifier' => 'verifier-'.$attempt,
        ]);

        $token = oidcIdToken([
            'nonce' => $nonce,
            'jti' => $jti,
            'exp' => $exp,
        ]);

        fakeOidc(fn (HttpClientRequest $request) => oidcHttp($request, ['id_token' => $token]));

        $request = Request::create(route('gatekeep.oidc.callback', [
            'connection' => $connection->id,
            'code' => 'auth-code',
            'state' => $state,
        ]), 'GET');

        return app(OidcDriver::class)->handleCallback($connection, $request);
    };

    $user = $runCallback('first');

    expect($user->email)->toBe('alice@acme.com');

    if ($store === 'database') {
        $this->artisan('gatekeep:prune')->assertSuccessful();

        $key = ReplayCacheKey::make($connection->id, 'oidc:'.$jti);
        $entry = ReplayCache::query()->whereKey($key)->first();

        expect($entry)->not->toBeNull()
            ->and($entry?->expires_at->greaterThan(CarbonImmutable::now()))->toBeTrue();
    }

    expect(fn () => $runCallback('replay'))->toThrow(ReplayDetected::class);
})->with([
    'database' => 'database',
    'cache' => 'cache',
]);
