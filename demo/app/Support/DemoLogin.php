<?php

declare(strict_types=1);

namespace App\Support;

use Gatekeep\Contracts\ConnectionRepository;
use Gatekeep\Contracts\TenantResolver;
use Gatekeep\Models\SsoConnection;
use Illuminate\Http\Request;

final class DemoLogin
{
    public function __construct(
        private readonly TenantResolver $tenants,
        private readonly ConnectionRepository $connections,
    ) {}

    /**
     * @return array{tenant: string, name: string, protocol: string, url: string}|null
     */
    public function link(Request $request): ?array
    {
        $tenant = $this->tenants->resolve($request);

        if (! is_string($tenant) || $tenant === '') {
            return null;
        }

        $connection = $this->connections
            ->forTenant($tenant)
            ->first(fn (SsoConnection $connection): bool => $connection->enabled);

        if (! $connection instanceof SsoConnection) {
            return null;
        }

        return [
            'tenant' => $tenant,
            'name' => $connection->name,
            'protocol' => $connection->protocol->value,
            'url' => route('gatekeep.login', [
                'connection' => $connection,
                'return_to' => '/dashboard',
                'force_authn' => 1,
            ]),
        ];
    }
}
