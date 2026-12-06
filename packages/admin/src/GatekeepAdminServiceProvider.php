<?php

declare(strict_types=1);

namespace Gatekeep\Admin;

use Gatekeep\Admin\Support\AdminAssets;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\View;
use Illuminate\Support\ServiceProvider;
use Illuminate\View\View as ViewContract;

final class GatekeepAdminServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(dirname(__DIR__).'/config/admin.php', 'gatekeep-admin');
    }

    public function boot(): void
    {
        $this->loadViewsFrom(dirname(__DIR__).'/resources/views', 'gatekeep-admin');
        $this->registerPages();
        $this->registerGate();
        $this->registerRoutes();
        $this->registerAssets();

        $this->publishes([
            dirname(__DIR__).'/config/admin.php' => config_path('gatekeep-admin.php'),
        ], 'gatekeep-admin-config');
    }

    private function registerPages(): void
    {
        $configured = config('inertia.pages.paths', []);
        $paths = is_array($configured) ? $configured : [];
        $pages = dirname(__DIR__).'/resources/js/Pages';

        if (! in_array($pages, $paths, true)) {
            $paths[] = $pages;
        }

        config(['inertia.pages.paths' => array_values($paths)]);
    }

    private function registerGate(): void
    {
        Gate::define('manageSso', function (mixed $user, mixed $tenantKey = null): bool {
            if (! $user instanceof Authenticatable || ! is_string($tenantKey) || $tenantKey === '') {
                return false;
            }

            $authorizer = GatekeepAdmin::authorizer();

            if ($authorizer === null) {
                return true;
            }

            return $authorizer($user, $tenantKey) === true;
        });
    }

    private function registerRoutes(): void
    {
        if (config('gatekeep-admin.register_routes', true) !== true) {
            return;
        }

        require dirname(__DIR__).'/routes/admin.php';

        $router = $this->app->make(Router::class);
        $router->getRoutes()->refreshNameLookups();
        $router->getRoutes()->refreshActionLookups();
    }

    private function registerAssets(): void
    {
        View::composer('gatekeep-admin::app', function (ViewContract $view): void {
            $view->with('entry', $this->app->make(AdminAssets::class)->entry());
        });
    }
}
