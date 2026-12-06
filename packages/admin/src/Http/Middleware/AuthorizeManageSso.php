<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Middleware;

use Closure;
use Gatekeep\Admin\Support\TenantContext;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Symfony\Component\HttpFoundation\Response;

final class AuthorizeManageSso
{
    public function __construct(private readonly TenantContext $tenants) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $tenant = $this->tenants->resolve($request);

        if ($tenant === null) {
            abort(403);
        }

        Gate::authorize('manageSso', $tenant);

        $request->attributes->set('gatekeep_tenant', $tenant);

        return $next($request);
    }
}
