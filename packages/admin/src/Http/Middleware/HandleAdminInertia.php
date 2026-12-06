<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Inertia\Middleware;
use Symfony\Component\HttpFoundation\Response;

final class HandleAdminInertia extends Middleware
{
    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        config(['inertia.ssr.enabled' => false]);

        return parent::handle($request, $next);
    }

    public function rootView(Request $request): string
    {
        return 'gatekeep-admin::app';
    }

    public function version(Request $request): ?string
    {
        $manifest = dirname(__DIR__, 3).'/resources/dist/manifest.json';

        if (! is_file($manifest)) {
            $manifest = dirname(__DIR__, 3).'/resources/dist/.vite/manifest.json';
        }

        if (! is_file($manifest)) {
            return null;
        }

        $hash = hash_file('xxh128', $manifest);

        return is_string($hash) ? $hash : null;
    }

    /**
     * @return array<string, mixed>
     */
    public function share(Request $request): array
    {
        /** @var array<string, mixed> $shared */
        $shared = parent::share($request);
        $shared['flash'] = [
            'status' => $this->status($request),
            'test' => $this->testResult($request),
        ];
        $shared['navigation'] = $this->navigation();

        return $shared;
    }

    private function status(Request $request): ?string
    {
        if (! $request->hasSession()) {
            return null;
        }

        $status = $request->session()->get('status');

        return is_string($status) && $status !== '' ? $status : null;
    }

    /**
     * @return array{ok: bool, message: string}|null
     */
    private function testResult(Request $request): ?array
    {
        if (! $request->hasSession()) {
            return null;
        }

        $result = $request->session()->get('connection_test');

        if (! is_array($result) || ! is_bool($result['ok'] ?? null) || ! is_string($result['message'] ?? null)) {
            return null;
        }

        return [
            'ok' => $result['ok'],
            'message' => $result['message'],
        ];
    }

    /**
     * @return array{connections: string, attempts: string}|null
     */
    private function navigation(): ?array
    {
        if (! app('router')->has('gatekeep.admin.connections.index')) {
            return null;
        }

        return [
            'connections' => route('gatekeep.admin.connections.index'),
            'attempts' => route('gatekeep.admin.login-attempts.index'),
        ];
    }
}
