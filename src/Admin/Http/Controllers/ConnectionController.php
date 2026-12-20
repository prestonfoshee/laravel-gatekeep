<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Controllers;

use Gatekeep\Admin\Http\Requests\ConnectionRequest;
use Gatekeep\Admin\Support\ConnectionPresenter;
use Gatekeep\Admin\Support\ConnectionStore;
use Gatekeep\Admin\Support\TenantContext;
use Gatekeep\Models\SsoConnection;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

final class ConnectionController
{
    public function __construct(
        private readonly TenantContext $tenants,
        private readonly ConnectionStore $store,
        private readonly ConnectionPresenter $presenter,
    ) {}

    public function index(Request $request): JsonResponse
    {
        $tenant = $this->tenants->id($request);
        $connections = [];

        foreach (SsoConnection::query()->where('tenant_key', $tenant)->orderBy('name')->orderBy('id')->get() as $connection) {
            $connections[] = $this->presenter->summary($connection);
        }

        return response()->json([
            'tenant' => $tenant,
            'connections' => $connections,
        ]);
    }

    public function store(ConnectionRequest $request): JsonResponse
    {
        $tenant = $this->tenants->id($request);
        $connection = $this->store->create($tenant, $request->toInput());

        return response()->json([
            'tenant' => $tenant,
            'message' => 'Connection saved.',
            'connection' => $this->presenter->detail($connection),
        ], 201);
    }

    public function show(Request $request, string $connection): JsonResponse
    {
        $model = $this->tenants->connection($request, $connection);

        return response()->json([
            'tenant' => $this->tenants->id($request),
            'connection' => $this->presenter->detail($model),
        ]);
    }

    public function update(ConnectionRequest $request, string $connection): JsonResponse
    {
        $model = $this->tenants->connection($request, $connection);
        $updated = $this->store->update($model, $request->toInput());

        return response()->json([
            'tenant' => $this->tenants->id($request),
            'message' => 'Connection saved.',
            'connection' => $this->presenter->detail($updated),
        ]);
    }

    public function destroy(Request $request, string $connection): Response
    {
        $model = $this->tenants->connection($request, $connection);
        $model->delete();

        return response()->noContent();
    }
}
