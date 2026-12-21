<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Support;

use Gatekeep\Gatekeep;
use Gatekeep\Integrations\Stancl\StanclTenantResolver;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Resolvers\SubdomainResolver;
use Illuminate\Http\Request;
use Stringable;

/**
 * The tenant for an admin request.
 *
 * Stancl wins when tenancy is initialized. Otherwise the subdomain is used.
 * Email discovery is intentionally skipped.
 */
final class TenantContext
{
    public function __construct(
        private readonly StanclTenantResolver $stancl,
        private readonly SubdomainResolver $subdomains,
        private readonly Gatekeep $gatekeep,
    ) {}

    public function id(Request $request): string
    {
        $tenant = $request->attributes->get('gatekeep_tenant');

        if (! is_string($tenant) || $tenant === '') {
            abort(403);
        }

        return $tenant;
    }

    public function connection(Request $request, string $id): SsoConnection
    {
        $connection = SsoConnection::query()
            ->where('tenant_key', $this->id($request))
            ->whereKey($id)
            ->first();

        if (! $connection instanceof SsoConnection) {
            abort(404);
        }

        return $connection;
    }

    public function resolve(Request $request): ?string
    {
        $tenant = $this->key($this->stancl->resolve($request));

        if ($tenant !== null) {
            return $tenant;
        }

        $tenant = $this->key($this->subdomains->resolve($request));

        if ($tenant !== null) {
            return $tenant;
        }

        $resolver = $this->gatekeep->adminTenantResolver();

        if ($resolver === null) {
            return null;
        }

        return $this->key($resolver($request));
    }

    private function key(mixed $tenant): ?string
    {
        if (is_int($tenant)) {
            return (string) $tenant;
        }

        if ($tenant instanceof Stringable) {
            $tenant = (string) $tenant;
        }

        if (! is_string($tenant)) {
            return null;
        }

        $tenant = trim($tenant);

        return $tenant === '' ? null : $tenant;
    }
}
