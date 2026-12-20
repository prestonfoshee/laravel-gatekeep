<?php

declare(strict_types=1);

namespace Gatekeep\Oidc;

use Carbon\CarbonImmutable;
use Gatekeep\Contracts\AttributeMapper;
use Gatekeep\Contracts\ProtocolDriver;
use Gatekeep\Contracts\ReplayGuard;
use Gatekeep\Enums\Protocol;
use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Exceptions\ReplayDetected;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Exceptions\StateMismatch;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Support\SafeRedirect;
use Gatekeep\Validation\ConnectionConfigValidator;
use Gatekeep\ValueObjects\LoginIntent;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Validation\ValidationException;

final class OidcDriver implements ProtocolDriver
{
    public function __construct(
        private readonly ConnectionConfigValidator $validator,
        private readonly OidcClient $client,
        private readonly IdTokenValidator $tokens,
        private readonly AttributeMapper $attributes,
        private readonly SafeRedirect $redirects,
        private readonly ReplayGuard $replay,
    ) {}

    public function protocol(): Protocol
    {
        return Protocol::Oidc;
    }

    public function redirect(SsoConnection $connection, LoginIntent $intent): RedirectResponse
    {
        $configuration = $this->configuration($connection);
        $document = $this->client->discover($configuration->issuer);
        $state = $this->random();
        $nonce = $this->random();
        $verifier = $this->usePkce() ? $this->random() : null;
        $returnTo = $this->redirects->sanitize($intent->returnTo ?? $intent->relayState);

        session()->put(OidcSession::transaction($connection->id), [
            'state' => $state,
            'nonce' => $nonce,
            'code_verifier' => $verifier,
        ]);

        if ($returnTo !== null) {
            session()->put(OidcSession::returnTo($connection->id), $returnTo);
        } else {
            session()->forget(OidcSession::returnTo($connection->id));
        }

        return redirect()->away($this->authorize($document, $configuration, $state, $nonce, $verifier, $intent->forceAuthn));
    }

    public function handleCallback(SsoConnection $connection, Request $request): SsoUser
    {
        $configuration = $this->configuration($connection);
        $transaction = $this->pullTransaction($connection->id, $request);
        $this->rejectProviderError($request);
        $code = $this->code($request);

        if ($this->usePkce() && $transaction['code_verifier'] === null) {
            throw new StateMismatch;
        }

        $document = $this->client->discover($configuration->issuer);
        $tokens = $this->client->exchangeCode(
            $document->tokenEndpoint,
            $configuration->clientId,
            $configuration->clientSecret,
            $code,
            $configuration->redirectUri,
            $transaction['code_verifier'],
        );
        $claims = $this->tokens->validate(
            $tokens['id_token'],
            $document->jwksUri,
            $document->issuer,
            $configuration->clientId,
            $transaction['nonce'],
        );

        if ($document->userinfoEndpoint !== null && is_string($tokens['access_token'])) {
            $claims = $this->merge($claims, $this->client->userinfo($document->userinfoEndpoint, $tokens['access_token']));
        }

        $this->claimToken($connection, $claims);

        return $this->userFrom($connection, $claims);
    }

    public function metadata(SsoConnection $connection): ?Response
    {
        return null;
    }

    private function configuration(SsoConnection $connection): OidcConfiguration
    {
        try {
            $validated = $this->validator->validate(Protocol::Oidc, $connection->config);
        } catch (ValidationException) {
            throw new SsoException('The SSO connection is not configured for OIDC.');
        }

        $issuer = $validated['issuer'] ?? null;
        $clientId = $validated['client_id'] ?? null;
        $clientSecret = $validated['client_secret'] ?? null;
        $redirectUri = $validated['redirect_uri'] ?? null;

        if (! is_string($issuer) || ! is_string($clientId) || ! is_string($clientSecret)) {
            throw new SsoException('The SSO connection is not configured for OIDC.');
        }

        if (! is_string($redirectUri) || $redirectUri === '') {
            $redirectUri = route('gatekeep.oidc.callback', $connection);
        }

        return new OidcConfiguration(
            issuer: $issuer,
            clientId: $clientId,
            clientSecret: $clientSecret,
            redirectUri: $redirectUri,
            scopes: $this->scopes($validated['scopes'] ?? null),
        );
    }

    /**
     * @return array{nonce: string, code_verifier: string|null}
     */
    private function pullTransaction(string $connectionId, Request $request): array
    {
        $stored = session()->pull(OidcSession::transaction($connectionId));
        $given = $request->query('state');
        $state = is_array($stored) ? ($stored['state'] ?? null) : null;
        $nonce = is_array($stored) ? ($stored['nonce'] ?? null) : null;
        $verifier = is_array($stored) ? ($stored['code_verifier'] ?? null) : null;

        if (! is_string($state) || $state === '' || ! is_string($given) || $given === '' || ! hash_equals($state, $given)) {
            throw new StateMismatch;
        }

        if (! is_string($nonce) || $nonce === '') {
            throw new StateMismatch;
        }

        if ($verifier !== null && ! is_string($verifier)) {
            throw new StateMismatch;
        }

        return [
            'nonce' => $nonce,
            'code_verifier' => $verifier,
        ];
    }

    private function rejectProviderError(Request $request): void
    {
        $error = $request->query('error');

        if (is_string($error) && $error !== '') {
            throw new SsoException('The identity provider rejected the login.');
        }
    }

    private function code(Request $request): string
    {
        $code = $request->query('code');

        if (! is_string($code) || $code === '' || strlen($code) > 2048 || preg_match('/\s/', $code) === 1) {
            throw new SsoException('The OIDC callback did not include an authorization code.');
        }

        return $code;
    }

    private function authorize(
        DiscoveryDocument $document,
        OidcConfiguration $configuration,
        string $state,
        string $nonce,
        ?string $verifier,
        bool $forceAuthn,
    ): string {
        $parameters = [
            'response_type' => 'code',
            'client_id' => $configuration->clientId,
            'redirect_uri' => $configuration->redirectUri,
            'scope' => implode(' ', $configuration->scopes),
            'state' => $state,
            'nonce' => $nonce,
        ];

        if (is_string($verifier) && $verifier !== '') {
            $parameters['code_challenge'] = $this->challenge($verifier);
            $parameters['code_challenge_method'] = 'S256';
        }

        if ($forceAuthn) {
            $parameters['prompt'] = 'login';
        }

        $separator = str_contains($document->authorizationEndpoint, '?') ? '&' : '?';

        return $document->authorizationEndpoint.$separator.http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * @return list<string>
     */
    private function scopes(mixed $configured): array
    {
        $scopes = [];

        if (is_array($configured)) {
            foreach ($configured as $scope) {
                if (is_string($scope) && $scope !== '') {
                    $scopes[] = $scope;
                }
            }
        }

        if ($scopes === []) {
            $fallback = config('gatekeep.oidc.scopes', ['openid', 'email', 'profile']);

            if (is_array($fallback)) {
                foreach ($fallback as $scope) {
                    if (is_string($scope) && $scope !== '') {
                        $scopes[] = $scope;
                    }
                }
            }
        }

        if (! in_array('openid', $scopes, true)) {
            array_unshift($scopes, 'openid');
        }

        return array_values(array_unique($scopes));
    }

    /**
     * @param  array<string, mixed>  $claims
     * @param  array<string, mixed>  $userinfo
     * @return array<string, mixed>
     */
    private function merge(array $claims, array $userinfo): array
    {
        $subject = $claims['sub'] ?? null;
        $infoSubject = $userinfo['sub'] ?? null;

        if (! is_string($subject) || ! is_string($infoSubject) || ! hash_equals($subject, $infoSubject)) {
            throw new InvalidSignature('The userinfo subject does not match the ID token.');
        }

        $merged = $claims;

        foreach ($userinfo as $key => $value) {
            if ($key === 'sub') {
                continue;
            }

            $merged[$key] = $value;
        }

        if (
            array_key_exists('email', $userinfo)
            && ! array_key_exists('email_verified', $userinfo)
            && ($claims['email'] ?? null) !== $userinfo['email']
        ) {
            unset($merged['email_verified']);
        }

        return $merged;
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function claimToken(SsoConnection $connection, array $claims): void
    {
        $jti = $claims['jti'] ?? null;
        $expires = $claims['exp'] ?? null;

        if (! is_string($jti) || $jti === '' || ! is_int($expires)) {
            return;
        }

        if (strlen($jti) > 1024) {
            throw new InvalidSignature;
        }

        $expiresAt = CarbonImmutable::createFromTimestamp($expires)->addSeconds($this->clockSkew());

        if (! $this->replay->claim($connection->id, 'oidc:'.$jti, $expiresAt)) {
            throw new ReplayDetected;
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function userFrom(SsoConnection $connection, array $claims): SsoUser
    {
        $subject = $claims['sub'] ?? null;

        if (! is_string($subject) || $subject === '' || strlen($subject) > 255) {
            throw new InvalidSignature;
        }

        $mapped = $this->attributes->map($connection, $claims);
        $email = $mapped->email;

        if ($email === null || $email === '' || strlen($email) > 255) {
            throw new SsoException('The identity provider did not return an email address.');
        }

        $emailVerified = is_string($claims['email'] ?? null)
            && trim($claims['email']) === $email
            && is_bool($claims['email_verified'] ?? null)
            ? $claims['email_verified']
            : null;

        return new SsoUser(
            id: $subject,
            email: $email,
            firstName: $this->name($mapped->firstName),
            lastName: $this->name($mapped->lastName),
            groups: $this->groups($mapped->groups),
            raw: $claims,
            emailVerified: $emailVerified,
        );
    }

    private function name(?string $value): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }

        if (strlen($value) > 255) {
            throw new SsoException('The identity provider returned a profile that cannot be stored.');
        }

        return $value;
    }

    /**
     * @param  list<string>  $groups
     * @return list<string>
     */
    private function groups(array $groups): array
    {
        if (count($groups) > 100) {
            throw new SsoException('The identity provider returned a profile that cannot be stored.');
        }

        foreach ($groups as $group) {
            if (strlen($group) > 255) {
                throw new SsoException('The identity provider returned a profile that cannot be stored.');
            }
        }

        return $groups;
    }

    private function clockSkew(): int
    {
        $value = config('gatekeep.oidc.clock_skew_seconds', 120);
        $seconds = is_numeric($value) ? (int) $value : 120;

        return max(0, $seconds);
    }

    private function usePkce(): bool
    {
        return config('gatekeep.oidc.use_pkce') !== false;
    }

    private function random(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    private function challenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }
}
