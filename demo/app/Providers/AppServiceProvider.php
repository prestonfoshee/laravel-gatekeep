<?php

namespace App\Providers;

use Illuminate\Support\Facades\Vite;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        //
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        Vite::prefetch(concurrency: 3);

        config(['gatekeep.outbound.allowed_private_hosts' => ['keycloak.test']]);

        $this->app->booted(function (): void {
            $configured = config('inertia.pages.paths', []);
            $paths = is_array($configured) ? $configured : [];
            $pages = resource_path('js/Pages');

            if (! in_array($pages, $paths, true)) {
                $paths[] = $pages;
            }

            config(['inertia.pages.paths' => array_values($paths)]);
        });
    }
}
