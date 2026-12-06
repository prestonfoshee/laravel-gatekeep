<?php

declare(strict_types=1);

namespace Gatekeep\Http\Middleware;

use Closure;
use Gatekeep\Contracts\ConnectionRepository;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Support\DomainNormalizer;
use Gatekeep\Support\SafeRedirect;
use Illuminate\Http\Request;

/**
 * Sends a password login to SSO when the email domain is enforced.
 *
 * A domain is enforced when its enabled connection has `provisioning.enforce_sso`
 * set to boolean true. If that key is missing, `gatekeep.enforce_sso` is used.
 */
final class RedirectIfSsoRequired
{
    public function __construct(
        private readonly ConnectionRepository $connections,
        private readonly SafeRedirect $redirects,
    ) {}

    /**
     * @param  Closure(Request): mixed  $next
     */
    public function handle(Request $request, Closure $next): mixed
    {
        $connection = $this->enforcedConnection($request);

        if ($connection === null) {
            return $next($request);
        }

        $connectionId = $connection->getKey();

        if (! is_string($connectionId) || $connectionId === '') {
            return $next($request);
        }

        $parameters = ['connection' => $connectionId];
        $returnTo = $request->input('return_to');

        if (is_string($returnTo)) {
            $safe = $this->redirects->sanitize($returnTo);

            if ($safe !== null) {
                $parameters['return_to'] = $safe;
            }
        }

        return redirect()->route('gatekeep.login', $parameters);
    }

    private function enforcedConnection(Request $request): ?SsoConnection
    {
        $email = $request->input('email');

        if (! is_string($email) || trim($email) === '') {
            return null;
        }

        $domain = DomainNormalizer::fromEmail($email);

        if ($domain === null) {
            return null;
        }

        $connection = $this->connections->forDomain($domain);

        if ($connection === null || ! $this->enforcesSso($connection)) {
            return null;
        }

        return $connection;
    }

    private function enforcesSso(SsoConnection $connection): bool
    {
        $provisioning = $connection->provisioning;

        if (is_array($provisioning) && array_key_exists('enforce_sso', $provisioning)) {
            return $provisioning['enforce_sso'] === true;
        }

        return config('gatekeep.enforce_sso') === true;
    }
}
