<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Controllers;

use Gatekeep\Admin\Support\AdminAssets;
use Gatekeep\Admin\Support\TenantContext;
use Illuminate\Contracts\View\View;
use Illuminate\Http\Request;

final class SpaController
{
    public function __construct(
        private readonly TenantContext $tenants,
        private readonly AdminAssets $assets,
    ) {}

    public function show(Request $request): View
    {
        $prefix = config('gatekeep.admin.route_prefix', 'sso/admin');
        $trimmed = trim(is_string($prefix) ? $prefix : 'sso/admin', '/');
        $basePath = '/'.$trimmed;
        $apiBase = ($trimmed === '' ? '' : $basePath).'/api';

        return view('gatekeep::admin', [
            'entry' => $this->assets->entry(),
            'config' => [
                'tenant' => $this->tenants->id($request),
                'basePath' => $basePath,
                'apiBase' => $apiBase,
            ],
        ]);
    }
}
