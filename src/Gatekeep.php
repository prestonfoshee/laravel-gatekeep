<?php

declare(strict_types=1);

namespace Gatekeep;

use Closure;
use Gatekeep\Models\SsoConnection;
use Illuminate\Contracts\Auth\Authenticatable;

final class Gatekeep
{
    /**
     * @var (Closure(list<string>, Authenticatable, SsoConnection): void)|null
     */
    private ?Closure $groupMapper = null;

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
}
