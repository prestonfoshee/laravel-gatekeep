<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Controllers;

use Gatekeep\Admin\Support\ConnectionTester;
use Gatekeep\Admin\Support\TenantContext;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class ConnectionTestController
{
    public function __construct(
        private readonly TenantContext $tenants,
        private readonly ConnectionTester $tester,
    ) {}

    public function store(Request $request, string $connection): JsonResponse
    {
        $model = $this->tenants->connection($request, $connection);

        return response()->json($this->tester->test($model));
    }
}
