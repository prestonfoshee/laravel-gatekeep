<?php

declare(strict_types=1);

namespace Gatekeep;

use Closure;
use Gatekeep\Http\CsrfExemption;
use Gatekeep\Models\SsoConnection;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Routing\RouteCollectionInterface;
use Illuminate\Routing\Router;

final class Gatekeep
{
    /**
     * @var (Closure(list<string>, Authenticatable, SsoConnection): void)|null
     */
    private ?Closure $groupMapper = null;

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
