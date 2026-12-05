<?php

declare(strict_types=1);

namespace Gatekeep\Integrations\Stancl;

use Gatekeep\Contracts\TenantResolver;
use Illuminate\Http\Request;
use Stancl\Tenancy\Contracts\Tenant;
use Stancl\Tenancy\Tenancy;

/**
 * Reads the current stancl/tenancy tenant. Central requests are not initialized,
 * so this returns null and the next resolver runs.
 */
final class StanclTenantResolver implements TenantResolver
{
    /**
     * @param  class-string  $tenancy
     */
    public function __construct(private readonly string $tenancy = Tenancy::class) {}

    public function resolve(Request $request, ?string $email = null): ?string
    {
        if (! class_exists($this->tenancy) || ! class_exists(Tenancy::class)) {
            return null;
        }

        $tenancy = app($this->tenancy);

        if (! $tenancy instanceof Tenancy || $tenancy->initialized !== true) {
            return null;
        }

        $tenant = $tenancy->tenant;

        if (! $tenant instanceof Tenant) {
            return null;
        }

        return $this->tenantKey($tenant->getTenantKey());
    }

    private function tenantKey(mixed $key): ?string
    {
        if (is_int($key)) {
            return (string) $key;
        }

        if (! is_string($key)) {
            return null;
        }

        $key = trim($key);

        return $key === '' ? null : $key;
    }
}
