# Install

Gatekeep supports PHP 8.2–8.4 and Laravel 12 or 13. Laravel 13 requires PHP 8.3.

```bash
composer require prestonfoshee/laravel-gatekeep
```

That constraint resolves from Packagist after `v1.0.0` is tagged. Until the package is published, install it from a checkout:

```bash
composer config repositories.gatekeep path ../laravel-gatekeep
composer require prestonfoshee/laravel-gatekeep:@dev
```

The service provider is auto-discovered. Publish the config and migrations, then migrate:

```bash
php artisan vendor:publish --tag=gatekeep-config
php artisan vendor:publish --tag=gatekeep-migrations
php artisan migrate
```

Set `APP_KEY`. Connection config and service-provider private keys use Laravel's encrypted casts, so a missing key makes those rows unreadable.

`stancl/tenancy` is suggested, not required. Leave it out unless you use the stancl resolver. See [Tenancy and the login form](/tenancy).

The admin UI is a separate package, `prestonfoshee/laravel-gatekeep-admin`. Inertia, React, and Vite belong to that package and to the demo app. They are not requirements of this package.

```bash
composer config repositories.gatekeep-admin path ../laravel-gatekeep/packages/admin
composer require prestonfoshee/laravel-gatekeep-admin:@dev
```

Publish the admin config to change its prefix:

```bash
php artisan vendor:publish --tag=gatekeep-admin-config
```

The prebuilt admin assets ship in the package. A host app does not run Vite to serve them.
