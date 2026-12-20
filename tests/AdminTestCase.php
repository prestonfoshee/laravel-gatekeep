<?php

declare(strict_types=1);

namespace Gatekeep\Tests;

use Closure;
use Gatekeep\GatekeepServiceProvider;
use Gatekeep\Tests\Fixtures\User;
use Illuminate\Foundation\Application;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider as IlluminateServiceProvider;

abstract class AdminTestCase extends TestCase
{
    public static bool $adminEnabled = true;

    /**
     * @var (Closure(Application): void)|null
     */
    public static ?Closure $beforeBooted = null;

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
        $app['config']->set('gatekeep.admin.enabled', self::$adminEnabled);

        if (self::$beforeBooted !== null) {
            $callback = self::$beforeBooted;
            $app->booting(static function () use ($callback, $app): void {
                $callback($app);
            });
        }
    }

    /**
     * @param  Application  $app
     * @return array<int, class-string<IlluminateServiceProvider>>
     */
    protected function getPackageProviders($app)
    {
        return [
            GatekeepServiceProvider::class,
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
