<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Controllers;

use Gatekeep\Admin\Support\TenantContext;
use Gatekeep\Models\LoginAttempt;
use Gatekeep\Models\SsoConnection;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class LoginAttemptController
{
    public function __construct(private readonly TenantContext $tenants) {}

    public function index(Request $request): JsonResponse
    {
        $tenant = $this->tenants->id($request);
        $names = [];

        foreach (SsoConnection::query()->where('tenant_key', $tenant)->pluck('name', 'id') as $id => $name) {
            if (is_string($id) && is_string($name)) {
                $names[$id] = $name;
            }
        }

        $attempts = [];

        if ($names !== []) {
            foreach (
                LoginAttempt::query()
                    ->whereIn('sso_connection_id', array_keys($names))
                    ->orderByDesc('id')
                    ->limit(50)
                    ->get() as $attempt
            ) {
                $connectionId = $attempt->sso_connection_id;

                $attempts[] = [
                    'id' => $attempt->id,
                    'connection' => is_string($connectionId) ? ($names[$connectionId] ?? '') : '',
                    'status' => $attempt->status,
                    'error_code' => $attempt->error_code,
                    'ip' => $attempt->ip,
                    'created_at' => $attempt->created_at?->toIso8601String(),
                ];
            }
        }

        return response()->json([
            'tenant' => $tenant,
            'attempts' => $attempts,
        ]);
    }
}
