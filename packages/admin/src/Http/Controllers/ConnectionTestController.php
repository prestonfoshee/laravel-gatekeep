<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Controllers;

use Gatekeep\Admin\Support\ConnectionTester;
use Gatekeep\Admin\Support\TenantContext;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

final class ConnectionTestController
{
    public function __construct(
        private readonly TenantContext $tenants,
        private readonly ConnectionTester $tester,
    ) {}

    public function store(Request $request, string $connection): RedirectResponse
    {
        $model = $this->tenants->connection($request, $connection);

        return redirect()
            ->route('gatekeep.admin.connections.edit', $model)
            ->with('connection_test', $this->tester->test($model));
    }
}
