<?php

declare(strict_types=1);

use Gatekeep\Facades\Gatekeep;
use Gatekeep\GatekeepServiceProvider;
use Gatekeep\Http\CsrfExemption;
use Gatekeep\Tests\TestCase;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;

afterEach(function () {
    TestCase::$registerRoutes = true;
});

it('boots the package service provider', function () {
    expect(app()->getProvider(GatekeepServiceProvider::class))
        ->toBeInstanceOf(GatekeepServiceProvider::class);
});

it('registers login and metadata rate limiters with default and clamped limits', function () {
    expect(config('gatekeep.rate_limits.login_per_minute'))->toBe(60)
        ->and(config('gatekeep.rate_limits.metadata_per_minute'))->toBe(60);

    $request = Request::create('/sso/conn/login', 'GET');

    foreach (['gatekeep-login', 'gatekeep-metadata'] as $name) {
        $limiter = RateLimiter::limiter($name);
        expect($limiter)->toBeCallable();

        $limit = $limiter($request);

        expect($limit)->toBeInstanceOf(Limit::class)
            ->and($limit->maxAttempts)->toBe(60);
    }

    config()->set('gatekeep.rate_limits.login_per_minute', 0);
    config()->set('gatekeep.rate_limits.metadata_per_minute', -10);

    foreach (['gatekeep-login', 'gatekeep-metadata'] as $name) {
        $limiter = RateLimiter::limiter($name);
        expect($limiter)->toBeCallable();

        $limit = $limiter($request);

        expect($limit)->toBeInstanceOf(Limit::class)
            ->and($limit->maxAttempts)->toBe(1);
    }

    config()->set('gatekeep.rate_limits.login_per_minute', 'invalid');
    config()->set('gatekeep.rate_limits.metadata_per_minute', 'invalid');

    foreach (['gatekeep-login', 'gatekeep-metadata'] as $name) {
        $limiter = RateLimiter::limiter($name);
        expect($limiter)->toBeCallable();

        $limit = $limiter($request);

        expect($limit)->toBeInstanceOf(Limit::class)
            ->and($limit->maxAttempts)->toBe(60);
    }
});

it('does not register csrf exemptions when register_routes is false until Gatekeep::routes() is called', function () {
    $classes = CsrfExemption::classes();
    expect($classes)->not->toBeEmpty();

    $previous = [];

    foreach ($classes as $class) {
        $previous[$class] = app($class)->getExcludedPaths();
    }

    try {
        foreach ($classes as $class) {
            if (method_exists($class, 'flushState')) {
                $class::flushState();
            }
        }

        TestCase::$registerRoutes = false;
        $this->refreshApplication();

        foreach ($classes as $class) {
            expect(app($class)->getExcludedPaths())->toBe([]);
        }

        Route::prefix('tenants/{tenant}')->group(function () {
            Gatekeep::routes();
        });

        foreach ($classes as $class) {
            expect(app($class)->getExcludedPaths())
                ->toContain('tenants/*/sso/saml/*/acs')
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
