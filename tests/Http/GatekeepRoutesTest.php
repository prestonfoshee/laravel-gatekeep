<?php

declare(strict_types=1);

use Gatekeep\Facades\Gatekeep;
use Gatekeep\Tests\TestCase;
use Illuminate\Support\Facades\Route;

afterEach(function () {
    TestCase::$registerRoutes = true;
});

it('registers each sso route once', function () {
    expect(Route::has('gatekeep.discover'))->toBeTrue()
        ->and(Route::has('gatekeep.login'))->toBeTrue()
        ->and(Route::has('gatekeep.saml.metadata'))->toBeTrue()
        ->and(Route::has('gatekeep.saml.acs'))->toBeTrue()
        ->and(Route::has('gatekeep.oidc.callback'))->toBeTrue()
        ->and(namedRouteCount('gatekeep.discover'))->toBe(1);

    Gatekeep::routes();

    expect(namedRouteCount('gatekeep.discover'))->toBe(1)
        ->and(namedRouteCount('gatekeep.login'))->toBe(1);
});

it('skips automatic routes until Gatekeep::routes() is called', function () {
    TestCase::$registerRoutes = false;
    $this->refreshApplication();

    expect(Route::has('gatekeep.discover'))->toBeFalse()
        ->and(Route::has('gatekeep.login'))->toBeFalse();

    Route::middleware('signed')->group(function () {
        Gatekeep::routes();
    });

    $discover = Route::getRoutes()->getByName('gatekeep.discover');

    expect(Route::has('gatekeep.discover'))->toBeTrue()
        ->and(Route::has('gatekeep.oidc.callback'))->toBeTrue()
        ->and($discover)->not->toBeNull()
        ->and($discover->gatherMiddleware())->toContain('signed');

    Gatekeep::routes();

    expect(namedRouteCount('gatekeep.discover'))->toBe(1);
});

function namedRouteCount(string $name): int
{
    return collect(Route::getRoutes()->getRoutes())
        ->filter(fn ($route): bool => $route->getName() === $name)
        ->count();
}
