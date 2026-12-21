<?php

declare(strict_types=1);

namespace Gatekeep;

use Closure;
use Gatekeep\Http\CsrfExemption;
use Gatekeep\Models\SsoConnection;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Routing\RouteCollectionInterface;
use Illuminate\Routing\Router;

final class Gatekeep
{
    /**
     * @var (Closure(list<string>, Authenticatable, SsoConnection): void)|null
     */
    private ?Closure $groupMapper = null;

    /**
     * @var (Closure(SsoConnection, SsoUser): ?Authenticatable)|null
     */
    private ?Closure $userFinder = null;

    /**
     * @var (Closure(SsoConnection, SsoUser): Authenticatable)|null
     */
    private ?Closure $userCreator = null;

    /**
     * @var (Closure(Authenticatable, SsoConnection, SsoUser): bool)|null
     */
    private ?Closure $userUpdater = null;

    /**
     * @var (Closure(Authenticatable, string): bool)|null
     */
    private ?Closure $adminAuthorizer = null;

    /**
     * @var (Closure(Request): mixed)|null
     */
    private ?Closure $adminTenantResolver = null;

    private bool $routesRegistered = false;

    public function __construct(private readonly DriverManager $drivers) {}

    /**
     * @param  Closure(mixed): mixed  $callback
     */
    public function extend(string $driver, Closure $callback): self
    {
        $this->drivers->extend($driver, $callback);

        return $this;
    }

    public function driver(?string $driver = null): mixed
    {
        return $this->drivers->driver($driver);
    }

    /**
     * @param  Closure(list<string>, Authenticatable, SsoConnection): void  $callback
     */
    public function mapGroupsUsing(Closure $callback): self
    {
        $this->groupMapper = $callback;

        return $this;
    }

    /**
     * @param  Closure(SsoConnection, SsoUser): ?Authenticatable  $callback
     */
    public function findUserUsing(Closure $callback): self
    {
        $this->userFinder = $callback;

        return $this;
    }

    /**
     * @param  Closure(SsoConnection, SsoUser): Authenticatable  $callback
     */
    public function createUsersUsing(Closure $callback): self
    {
        $this->userCreator = $callback;

        return $this;
    }

    /**
     * @param  Closure(Authenticatable, SsoConnection, SsoUser): bool  $callback
     */
    public function updateUsersUsing(Closure $callback): self
    {
        $this->userUpdater = $callback;

        return $this;
    }

    /**
     * @param  Closure(Authenticatable, string): bool  $callback
     */
    public function authorizeAdminUsing(Closure $callback): self
    {
        $this->adminAuthorizer = $callback;

        return $this;
    }

    /**
     * @param  Closure(Request): mixed  $callback
     */
    public function resolveAdminTenantUsing(Closure $callback): self
    {
        $this->adminTenantResolver = $callback;

        return $this;
    }

    /**
     * @return (Closure(SsoConnection, SsoUser): ?Authenticatable)|null
     */
    public function userFinder(): ?Closure
    {
        return $this->userFinder;
    }

    /**
     * @return (Closure(SsoConnection, SsoUser): Authenticatable)|null
     */
    public function userCreator(): ?Closure
    {
        return $this->userCreator;
    }

    /**
     * @return (Closure(Authenticatable, SsoConnection, SsoUser): bool)|null
     */
    public function userUpdater(): ?Closure
    {
        return $this->userUpdater;
    }

    /**
     * @return (Closure(Authenticatable, string): bool)|null
     */
    public function adminAuthorizer(): ?Closure
    {
        return $this->adminAuthorizer;
    }

    /**
     * @return (Closure(Request): mixed)|null
     */
    public function adminTenantResolver(): ?Closure
    {
        return $this->adminTenantResolver;
    }

    public function resetHooks(): self
    {
        $this->groupMapper = null;
        $this->userFinder = null;
        $this->userCreator = null;
        $this->userUpdater = null;
        $this->adminAuthorizer = null;
        $this->adminTenantResolver = null;

        return $this;
    }

    /**
     * @param  list<string>  $groups
     */
    public function applyGroupMapping(array $groups, Authenticatable $user, SsoConnection $connection): void
    {
        if ($this->groupMapper === null) {
            return;
        }

        ($this->groupMapper)($groups, $user, $connection);
    }

    /**
     * Register the package routes once.
     *
     * Automatic registration follows `gatekeep.register_routes`. Call this from a
     * tenant route group when those routes must run after tenancy is initialized.
     */
    public function routes(): void
    {
        if ($this->routesRegistered) {
            return;
        }

        $this->routesRegistered = true;

        $router = app(Router::class);

        require __DIR__.'/../routes/gatekeep.php';

        $routes = $router->getRoutes();
        $routes->refreshNameLookups();
        $routes->refreshActionLookups();

        $this->exemptAssertionConsumerFromCsrf($routes);
    }

    private function exemptAssertionConsumerFromCsrf(RouteCollectionInterface $routes): void
    {
        $acsRoute = $routes->getByName('gatekeep.saml.acs');

        if ($acsRoute === null) {
            return;
        }

        $uri = ltrim($acsRoute->uri(), '/');
        $wildcard = preg_replace('/\{[^}]+\}/', '*', $uri);

        CsrfExemption::except(is_string($wildcard) ? $wildcard : $uri);
    }
}
