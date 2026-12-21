<?php

declare(strict_types=1);

namespace Gatekeep;

use Gatekeep\Attributes\ConfigurableAttributeMapper;
use Gatekeep\Console\GenerateSpCertificateCommand;
use Gatekeep\Console\PromoteSpCertificateCommand;
use Gatekeep\Console\PruneReplayCacheCommand;
use Gatekeep\Console\RefreshMetadataCommand;
use Gatekeep\Console\RetireSpCertificateCommand;
use Gatekeep\Contracts\AttributeMapper;
use Gatekeep\Contracts\ConnectionRepository;
use Gatekeep\Contracts\HostResolver;
use Gatekeep\Contracts\ReplayGuard;
use Gatekeep\Contracts\TenantResolver;
use Gatekeep\Contracts\UserProvisioner;
use Gatekeep\Exceptions\ProvisioningDenied;
use Gatekeep\Http\Middleware\RedirectIfSsoRequired;
use Gatekeep\Oidc\OidcDriver;
use Gatekeep\Replay\CacheReplayGuard;
use Gatekeep\Replay\DatabaseReplayGuard;
use Gatekeep\Repositories\EloquentConnectionRepository;
use Gatekeep\Resolvers\ChainResolver;
use Gatekeep\Saml\SamlDriver;
use Gatekeep\Support\DnsHostResolver;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\RateLimiter;
use InvalidArgumentException;
use Spatie\LaravelPackageTools\Package;
use Spatie\LaravelPackageTools\PackageServiceProvider;

final class GatekeepServiceProvider extends PackageServiceProvider
{
    public function configurePackage(Package $package): void
    {
        $package
            ->name('laravel-gatekeep')
            ->hasConfigFile()
            ->hasViews()
            ->hasCommand(PruneReplayCacheCommand::class)
            ->hasCommand(RefreshMetadataCommand::class)
            ->hasCommand(GenerateSpCertificateCommand::class)
            ->hasCommand(PromoteSpCertificateCommand::class)
            ->hasCommand(RetireSpCertificateCommand::class)
            ->hasMigrations([
                '2026_01_01_000001_create_sso_connections_table',
                '2026_01_01_000002_create_sso_connection_domains_table',
                '2026_01_01_000003_create_sso_identities_table',
                '2026_01_01_000004_create_sso_replay_cache_table',
                '2026_01_01_000005_create_sso_sp_certificates_table',
                '2026_01_01_000006_create_sso_login_attempts_table',
            ]);
    }

    public function packageRegistered(): void
    {
        $this->app->singleton(DriverManager::class, function (Application $app): DriverManager {
            $manager = new DriverManager($app);
            $manager->extend('saml', fn (): SamlDriver => $app->make(SamlDriver::class));
            $manager->extend('oidc', fn (): OidcDriver => $app->make(OidcDriver::class));

            return $manager;
        });

        $this->app->singleton(Gatekeep::class, fn (Application $app): Gatekeep => new Gatekeep($app->make(DriverManager::class)));

        $this->app->alias(Gatekeep::class, 'gatekeep');

        $this->app->singleton(ConnectionRepository::class, EloquentConnectionRepository::class);

        $this->app->singleton(ChainResolver::class, function (Application $app): ChainResolver {
            $resolvers = [];

            foreach ($this->resolverClasses() as $resolverClass) {
                $resolver = $app->make($resolverClass);

                if (! $resolver instanceof TenantResolver) {
                    throw new InvalidArgumentException($resolverClass.' must implement '.TenantResolver::class.'.');
                }

                $resolvers[] = $resolver;
            }

            return new ChainResolver($resolvers);
        });

        $this->app->singleton(TenantResolver::class, fn (Application $app): TenantResolver => $app->make(ChainResolver::class));

        $this->app->singleton(HostResolver::class, DnsHostResolver::class);

        $this->app->singleton(ReplayGuard::class, function (Application $app): ReplayGuard {
            $store = config('gatekeep.replay.store', 'database');

            return match ($store) {
                'cache' => $app->make(CacheReplayGuard::class),
                'database' => $app->make(DatabaseReplayGuard::class),
                default => throw new InvalidArgumentException('gatekeep.replay.store must be database or cache.'),
            };
        });

        $this->app->singleton(AttributeMapper::class, ConfigurableAttributeMapper::class);

        $this->app->bind(UserProvisioner::class, function (Application $app): UserProvisioner {
            $class = config('gatekeep.provisioning.provisioner');

            if (! is_string($class) || ! class_exists($class)) {
                throw new ProvisioningDenied;
            }

            $provisioner = $app->make($class);

            if (! $provisioner instanceof UserProvisioner) {
                throw new ProvisioningDenied;
            }

            return $provisioner;
        });
    }

    public function packageBooted(): void
    {
        $this->registerMiddleware();
        $this->registerRateLimiters();
        $this->registerRoutes();
        $this->registerAdmin();
        $this->schedulePrune();
        $this->scheduleMetadataRefresh();
    }

    private function registerMiddleware(): void
    {
        $this->app->make(Router::class)->aliasMiddleware('gatekeep.sso-required', RedirectIfSsoRequired::class);
    }

    private function registerRoutes(): void
    {
        if (config('gatekeep.register_routes', true) !== true) {
            return;
        }

        $this->app->make(Gatekeep::class)->routes();
    }

    private function registerAdmin(): void
    {
        if (config('gatekeep.admin.enabled') !== true) {
            return;
        }

        $this->registerAdminGate();
        $this->registerAdminRoutes();
    }

    private function registerAdminGate(): void
    {
        $this->app->booted(function (): void {
            if (Gate::has('manageSso')) {
                return;
            }

            Gate::define('manageSso', function (mixed $user, mixed $tenantKey = null): bool {
                if (! $user instanceof Authenticatable || ! is_string($tenantKey) || $tenantKey === '') {
                    return false;
                }

                $authorizer = app(Gatekeep::class)->adminAuthorizer();

                if ($authorizer === null) {
                    return false;
                }

                return $authorizer($user, $tenantKey) === true;
            });
        });
    }

    private function registerAdminRoutes(): void
    {
        $this->loadRoutesFrom(__DIR__.'/../routes/admin.php');
    }

    private function registerRateLimiters(): void
    {
        RateLimiter::for('gatekeep-discover', function (Request $request) {
            return Limit::perMinute($this->rateLimit('discover_per_minute', 10))->by('discover|'.($request->ip() ?? 'unknown'));
        });

        RateLimiter::for('gatekeep-acs', function (Request $request) {
            return Limit::perMinute($this->rateLimit('acs_per_minute', 30))->by('acs|'.($request->ip() ?? 'unknown'));
        });

        RateLimiter::for('gatekeep-oidc', function (Request $request) {
            return Limit::perMinute($this->rateLimit('acs_per_minute', 30))->by('oidc|'.($request->ip() ?? 'unknown'));
        });

        RateLimiter::for('gatekeep-login', function (Request $request) {
            return Limit::perMinute($this->rateLimit('login_per_minute', 60))->by('login|'.($request->ip() ?? 'unknown'));
        });

        RateLimiter::for('gatekeep-metadata', function (Request $request) {
            return Limit::perMinute($this->rateLimit('metadata_per_minute', 60))->by('metadata|'.($request->ip() ?? 'unknown'));
        });
    }

    private function rateLimit(string $key, int $default): int
    {
        $value = config('gatekeep.rate_limits.'.$key, $default);
        $limit = is_numeric($value) ? (int) $value : $default;

        return max(1, $limit);
    }

    private function schedulePrune(): void
    {
        $this->callAfterResolving(Schedule::class, function (Schedule $schedule): void {
            $schedule->command('gatekeep:prune')->hourly();
        });
    }

    private function scheduleMetadataRefresh(): void
    {
        $this->callAfterResolving(Schedule::class, function (Schedule $schedule): void {
            if (config('gatekeep.metadata_refresh.enabled') !== true) {
                return;
            }

            $event = $schedule->command('gatekeep:refresh-metadata');
            $frequency = config('gatekeep.metadata_refresh.schedule', 'daily');
            $frequency = is_string($frequency) ? $frequency : 'daily';

            match ($frequency) {
                'hourly' => $event->hourly(),
                'weekly' => $event->weekly(),
                default => $event->daily(),
            };
        });
    }

    /**
     * @return list<class-string<TenantResolver>>
     */
    private function resolverClasses(): array
    {
        $configured = config('gatekeep.resolvers', []);

        if (! is_array($configured)) {
            throw new InvalidArgumentException('gatekeep.resolvers must be a list of '.TenantResolver::class.' class names.');
        }

        $classes = [];

        foreach ($configured as $resolverClass) {
            if (! is_string($resolverClass) || ! is_a($resolverClass, TenantResolver::class, true)) {
                throw new InvalidArgumentException('Each gatekeep resolver must be a '.TenantResolver::class.' class name.');
            }

            if ($resolverClass === ChainResolver::class) {
                throw new InvalidArgumentException('ChainResolver cannot be nested in gatekeep.resolvers.');
            }

            $classes[] = $resolverClass;
        }

        return $classes;
    }
}
