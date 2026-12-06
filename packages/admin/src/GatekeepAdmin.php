<?php

declare(strict_types=1);

namespace Gatekeep\Admin;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

/**
 * Hooks for the admin UI.
 *
 * The default tenant is the current stancl tenant, then the subdomain. An email
 * address is never consulted, including `?email=`, because that resolver is for
 * discovery and would let one request select another tenant.
 */
final class GatekeepAdmin
{
    /**
     * @var (Closure(Authenticatable, string): bool)|null
     */
    private static ?Closure $authorizer = null;

    /**
     * @var (Closure(Request): mixed)|null
     */
    private static ?Closure $tenantResolver = null;

    private function __construct() {}

    /**
     * Extra manageSso check for the resolved tenant. The user is already authenticated.
     *
     * @param  (Closure(Authenticatable, string): bool)|null  $callback
     */
    public static function authorizeUsing(?Closure $callback): void
    {
        self::$authorizer = $callback;
    }

    /**
     * Used only when stancl and the subdomain do not resolve a tenant.
     *
     * @param  (Closure(Request): mixed)|null  $callback
     */
    public static function resolveTenantUsing(?Closure $callback): void
    {
        self::$tenantResolver = $callback;
    }

    /**
     * @return (Closure(Authenticatable, string): bool)|null
     */
    public static function authorizer(): ?Closure
    {
        return self::$authorizer;
    }

    /**
     * @return (Closure(Request): mixed)|null
     */
    public static function tenantResolver(): ?Closure
    {
        return self::$tenantResolver;
    }
}
