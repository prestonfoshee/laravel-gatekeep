<?php

declare(strict_types=1);

namespace Gatekeep\Tests;

use Gatekeep\Admin\GatekeepAdminServiceProvider;
use Gatekeep\GatekeepServiceProvider;
use Gatekeep\Tests\Fixtures\User;
use Illuminate\Foundation\Application;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider as IlluminateServiceProvider;
use Inertia\ServiceProvider as InertiaServiceProvider;

abstract class AdminTestCase extends TestCase
{
    public static bool $registerAdminRoutes = true;

    /**
     * @param  Application  $app
     */
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('app.url', 'http://acme.test');
        $app['config']->set('gatekeep.subdomain.base_domain', 'test');
        $app['config']->set('auth.providers.users.model', User::class);
        $app['config']->set('gatekeep.user_model', User::class);

        if (! self::$registerAdminRoutes) {
            $app['config']->set('gatekeep-admin.register_routes', false);
        }
    }

    /**
     * @param  Application  $app
     * @return array<int, class-string<IlluminateServiceProvider>>
     */
    protected function getPackageProviders($app)
    {
        return [
            InertiaServiceProvider::class,
            GatekeepServiceProvider::class,
            GatekeepAdminServiceProvider::class,
        ];
    }

    /**
     * @param  Router  $router
     */
    protected function defineRoutes($router): void
    {
        $router->get('/login', fn (): string => 'login')->name('login');
    }
}
