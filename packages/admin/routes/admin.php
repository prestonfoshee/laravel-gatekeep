<?php

declare(strict_types=1);

use Gatekeep\Admin\Http\Controllers\AssetController;
use Gatekeep\Admin\Http\Controllers\ConnectionController;
use Gatekeep\Admin\Http\Controllers\ConnectionTestController;
use Gatekeep\Admin\Http\Controllers\LoginAttemptController;
use Gatekeep\Admin\Http\Controllers\MetadataImportController;
use Gatekeep\Admin\Http\Middleware\AuthorizeManageSso;
use Gatekeep\Admin\Http\Middleware\HandleAdminInertia;
use Illuminate\Support\Facades\Route;

$prefix = config('gatekeep-admin.route_prefix', 'sso/admin');
$configured = config('gatekeep-admin.middleware', ['web', 'auth']);
$middleware = [];

foreach (is_array($configured) ? $configured : ['web', 'auth'] as $layer) {
    if (is_string($layer) && $layer !== '') {
        $middleware[] = $layer;
    }
}

$middleware[] = HandleAdminInertia::class;
$middleware[] = AuthorizeManageSso::class;

Route::middleware($middleware)
    ->prefix(is_string($prefix) ? trim($prefix, '/') : 'sso/admin')
    ->name('gatekeep.admin.')
    ->group(function (): void {
        Route::get('/', [ConnectionController::class, 'index'])->name('connections.index');
        Route::get('/connections/create', [ConnectionController::class, 'create'])->name('connections.create');
        Route::post('/connections', [ConnectionController::class, 'store'])->name('connections.store');
        Route::get('/connections/{connection}', [ConnectionController::class, 'edit'])->name('connections.edit');
        Route::put('/connections/{connection}', [ConnectionController::class, 'update'])->name('connections.update');
        Route::post('/connections/{connection}/metadata', [MetadataImportController::class, 'store'])->name('connections.metadata');
        Route::post('/connections/{connection}/test', [ConnectionTestController::class, 'store'])->name('connections.test');
        Route::get('/login-attempts', [LoginAttemptController::class, 'index'])->name('login-attempts.index');
        Route::get('/assets/{path}', [AssetController::class, 'show'])
            ->where('path', '.*')
            ->name('assets');
    });
