<?php

declare(strict_types=1);

use Gatekeep\Contracts\ReplayGuard;
use Gatekeep\GatekeepServiceProvider;
use Gatekeep\Http\CsrfExemption;
use Gatekeep\Replay\CacheReplayGuard;
use Gatekeep\Replay\DatabaseReplayGuard;
use Gatekeep\Tests\TestCase;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;

afterEach(function () {
    TestCase::$registerRoutes = true;
    app()->forgetInstance(ReplayGuard::class);
});

it('throws InvalidArgumentException when gatekeep.replay.store is invalid', function () {
    app()->forgetInstance(ReplayGuard::class);
    config()->set('gatekeep.replay.store', 'redis');

    expect(fn () => app(ReplayGuard::class))
        ->toThrow(InvalidArgumentException::class, 'gatekeep.replay.store must be database or cache.');
});

it('resolves CacheReplayGuard and DatabaseReplayGuard according to gatekeep.replay.store', function () {
    app()->forgetInstance(ReplayGuard::class);
    config()->set('gatekeep.replay.store', 'cache');

    expect(app(ReplayGuard::class))->toBeInstanceOf(CacheReplayGuard::class);

    app()->forgetInstance(ReplayGuard::class);
    config()->set('gatekeep.replay.store', 'database');

    expect(app(ReplayGuard::class))->toBeInstanceOf(DatabaseReplayGuard::class);
});

it('clamps non-positive rate limits to 1 across discover, acs, and oidc limiters', function (int $configured) {
    config()->set('gatekeep.rate_limits.discover_per_minute', $configured);
    config()->set('gatekeep.rate_limits.acs_per_minute', $configured);

    $request = Request::create('/sso/discover', 'POST');

    foreach (['gatekeep-discover', 'gatekeep-acs', 'gatekeep-oidc'] as $name) {
        $limiter = RateLimiter::limiter($name);
        expect($limiter)->toBeCallable();

        $limit = $limiter($request);

        expect($limit)->toBeInstanceOf(Limit::class)
            ->and($limit->maxAttempts)->toBe(1);
    }
})->with([
    'zero' => 0,
    'negative' => -5,
]);

it('falls back to default rate limits when configured values are non-numeric', function () {
    config()->set('gatekeep.rate_limits.discover_per_minute', 'unlimited');
    config()->set('gatekeep.rate_limits.acs_per_minute', 'fast');

    $request = Request::create('/sso/discover', 'POST');

    $expected = [
        'gatekeep-discover' => 10,
        'gatekeep-acs' => 30,
        'gatekeep-oidc' => 30,
    ];

    foreach ($expected as $name => $defaultAttempts) {
        $limiter = RateLimiter::limiter($name);
        expect($limiter)->toBeCallable();

        $limit = $limiter($request);

        expect($limit)->toBeInstanceOf(Limit::class)
            ->and($limit->maxAttempts)->toBe($defaultAttempts);
    }
});

it('registers custom route_prefix csrf exemptions trimmed of slashes without polluting defaults', function () {
    $classes = CsrfExemption::classes();
    expect($classes)->not->toBeEmpty();

    $previous = [];

    foreach ($classes as $class) {
        $previous[$class] = app($class)->getExcludedPaths();
    }

    try {
        TestCase::$registerRoutes = false;
        $this->refreshApplication();

        foreach ($classes as $class) {
            if (method_exists($class, 'flushState')) {
                $class::flushState();
            }
        }

        config()->set('gatekeep.route_prefix', '/custom/auth/');
        config()->set('gatekeep.register_routes', true);

        (new GatekeepServiceProvider(app()))->packageBooted();

        foreach ($classes as $class) {
            expect(app($class)->getExcludedPaths())
                ->toContain('custom/auth/saml/*/acs')
                ->not->toContain('sso/saml/*/acs');
        }
    } finally {
        TestCase::$registerRoutes = true;

        foreach ($classes as $class) {
            if (method_exists($class, 'flushState')) {
                $class::flushState();
            }
        }

        foreach ($previous as $class => $paths) {
            if (method_exists($class, 'except') && $paths !== []) {
                $class::except($paths);
            }
        }
    }
});
