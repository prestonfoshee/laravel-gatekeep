<?php

declare(strict_types=1);

namespace Gatekeep\Http\Controllers;

use Gatekeep\Contracts\ConnectionRepository;
use Gatekeep\Contracts\TenantResolver;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Support\DomainNormalizer;
use Gatekeep\Support\SafeRedirect;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

final class DiscoverController
{
    public function __construct(
        private readonly TenantResolver $tenants,
        private readonly ConnectionRepository $connections,
        private readonly SafeRedirect $redirects,
    ) {}

    public function __invoke(Request $request): JsonResponse|RedirectResponse
    {
        $rawEmail = $request->input('email');

        if ($rawEmail !== null && ! is_string($rawEmail)) {
            return $this->noSso();
        }

        $email = $rawEmail;
        $tenantKey = $this->tenants->resolve($request, $email);

        if ($tenantKey === null) {
            return $this->noSso();
        }

        $connection = $this->connectionFor($tenantKey, $email);

        if ($connection === null) {
            return $this->noSso();
        }

        $parameters = ['connection' => $connection->id];
        $returnTo = $request->input('return_to');

        if (is_string($returnTo)) {
            $safe = $this->redirects->sanitize($returnTo);

            if ($safe !== null) {
                $parameters['return_to'] = $safe;
            }
        }

        return redirect()->route('gatekeep.login', $parameters);
    }

    private function connectionFor(string $tenantKey, ?string $email): ?SsoConnection
    {
        $connections = $this->connections
            ->forTenant($tenantKey)
            ->filter(fn (SsoConnection $connection): bool => $connection->enabled)
            ->values();

        if ($connections->isEmpty()) {
            return null;
        }

        if ($email === null) {
            return $connections->first();
        }

        $domain = DomainNormalizer::fromEmail($email);

        if ($domain === null) {
            return null;
        }

        return $connections->first(
            fn (SsoConnection $connection): bool => in_array($domain, $connection->domains, true),
        );
    }

    private function noSso(): JsonResponse
    {
        return response()->json([
            'message' => 'no SSO',
        ], 422);
    }
}
