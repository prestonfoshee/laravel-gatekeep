<?php

declare(strict_types=1);

namespace Gatekeep\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static \Gatekeep\Gatekeep extend(string $driver, \Closure $callback)
 * @method static mixed driver(string|null $driver = null)
 * @method static \Gatekeep\Gatekeep mapGroupsUsing(\Closure $callback)
 * @method static \Gatekeep\Gatekeep findUserUsing(\Closure $callback)
 * @method static \Gatekeep\Gatekeep createUsersUsing(\Closure $callback)
 * @method static \Gatekeep\Gatekeep updateUsersUsing(\Closure $callback)
 * @method static \Gatekeep\Gatekeep authorizeAdminUsing(\Closure $callback)
 * @method static \Gatekeep\Gatekeep resolveAdminTenantUsing(\Closure $callback)
 * @method static \Gatekeep\Gatekeep resetHooks()
 * @method static void routes()
 *
 * @see \Gatekeep\Gatekeep
 */
final class Gatekeep extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return \Gatekeep\Gatekeep::class;
    }
}
