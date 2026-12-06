#!/bin/sh
set -eu

cd /opt/gatekeep/demo

if [ ! -f .env ]; then
    cp .env.example .env
fi

# artisan serve ignores process environment when .env exists, so the
# compose APP_KEY has to live in that file before the server starts.
if [ -n "${APP_KEY:-}" ]; then
    php -r '
        $path = ".env";
        $contents = file_get_contents($path);
        $line = "APP_KEY=".getenv("APP_KEY");
        $contents = preg_match("/^APP_KEY=.*$/m", $contents)
            ? preg_replace("/^APP_KEY=.*$/m", $line, $contents, 1)
            : $contents."\n".$line."\n";
        file_put_contents($path, $contents);
    '
fi

rm -f bootstrap/cache/packages.php bootstrap/cache/services.php bootstrap/cache/config.php
php artisan package:discover --ansi
php artisan migrate --force
php artisan db:seed --force
php artisan demo:sync-keycloak

exec php artisan serve --host=0.0.0.0 --port=8000
