<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Controllers;

use Gatekeep\Admin\Http\Requests\ConnectionRequest;
use Gatekeep\Admin\Support\ConnectionPresenter;
use Gatekeep\Admin\Support\ConnectionStore;
use Gatekeep\Admin\Support\TenantContext;
use Gatekeep\Models\SsoConnection;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

final class ConnectionController
{
    public function __construct(
        private readonly TenantContext $tenants,
        private readonly ConnectionStore $store,
        private readonly ConnectionPresenter $presenter,
    ) {}

    public function index(Request $request): Response
    {
        $tenant = $this->tenants->id($request);
        $connections = [];

        foreach (SsoConnection::query()->where('tenant_key', $tenant)->orderBy('name')->orderBy('id')->get() as $connection) {
            $connections[] = $this->presenter->summary($connection);
        }

        return Inertia::render('Connections/Index', [
            'tenant' => $tenant,
            'connections' => $connections,
            'links' => [
                'create' => route('gatekeep.admin.connections.create'),
            ],
        ]);
    }

    public function create(Request $request): Response
    {
        return Inertia::render('Connections/Create', [
            'tenant' => $this->tenants->id($request),
            'actions' => [
                'store' => route('gatekeep.admin.connections.store'),
                'index' => route('gatekeep.admin.connections.index'),
            ],
        ]);
    }

    public function store(ConnectionRequest $request): RedirectResponse
    {
        $connection = $this->store->create($this->tenants->id($request), $request->toInput());

        return redirect()
            ->route('gatekeep.admin.connections.edit', $connection)
            ->with('status', 'Connection saved.');
    }

    public function edit(Request $request, string $connection): Response
    {
        $model = $this->tenants->connection($request, $connection);

        return Inertia::render('Connections/Edit', [
            'tenant' => $this->tenants->id($request),
            'connection' => $this->presenter->detail($model),
            'csrf' => csrf_token(),
        ]);
    }

    public function update(ConnectionRequest $request, string $connection): RedirectResponse
    {
        $model = $this->tenants->connection($request, $connection);
        $this->store->update($model, $request->toInput());

        return redirect()
            ->route('gatekeep.admin.connections.edit', $model)
            ->with('status', 'Connection saved.');
    }
}
