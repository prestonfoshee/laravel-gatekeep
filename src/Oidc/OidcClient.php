<?php

declare(strict_types=1);

namespace Gatekeep\Oidc;

use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Exceptions\IssuerMismatch;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Support\OutboundHttpClient;
use Gatekeep\Support\OutboundUrlGuard;
use Illuminate\Support\Facades\Cache;
use JsonException;
use SensitiveParameter;

/**
 * Discovery, token, userinfo, and JWKS calls. Every request goes through OutboundHttpClient
 * with OutboundUrlGuard SSRF protection, CURLOPT_RESOLVE IP pinning, and explicit redirect policies.
 */
final class OidcClient
{
    private const MAX_BYTES = 262144;

    public function __construct(
        private readonly OutboundUrlGuard $urls,
        private readonly OutboundHttpClient $http,
    ) {}

    public function discover(string $issuer, bool $fresh = false): DiscoveryDocument
    {
        $issuer = rtrim(trim($issuer), '/');
        $this->assertIssuerUrl($issuer);

        $ttl = $this->discoveryCacheSeconds();

        if (! $fresh && $ttl > 0) {
            $cached = $this->discoveryFromCache(Cache::get($this->discoveryCacheKey($issuer)), $issuer);

            if ($cached instanceof DiscoveryDocument) {
                return $cached;
            }
        }

        $document = $this->getJson($issuer.'/.well-known/openid-configuration');
        $discovered = $document['issuer'] ?? null;

        if (! is_string($discovered) || ! hash_equals($issuer, rtrim($discovered, '/'))) {
            throw new IssuerMismatch;
        }

        $userinfo = $document['userinfo_endpoint'] ?? null;

        if ($userinfo !== null && ! is_string($userinfo)) {
            throw new SsoException('The OpenID provider response is invalid.');
        }

        if (is_string($userinfo)) {
            $this->assertAllowedUrl($userinfo);
        }

        $resolved = new DiscoveryDocument(
            issuer: $discovered,
            authorizationEndpoint: $this->endpoint($document, 'authorization_endpoint'),
            tokenEndpoint: $this->endpoint($document, 'token_endpoint'),
            jwksUri: $this->endpoint($document, 'jwks_uri'),
            userinfoEndpoint: $userinfo,
        );

        if ($ttl > 0) {
            Cache::put($this->discoveryCacheKey($issuer), [
                'issuer' => $resolved->issuer,
                'authorization_endpoint' => $resolved->authorizationEndpoint,
                'token_endpoint' => $resolved->tokenEndpoint,
                'jwks_uri' => $resolved->jwksUri,
                'userinfo_endpoint' => $resolved->userinfoEndpoint,
                'private_hosts' => $this->allowlistedHostsFor($resolved),
            ], $ttl);
        }

        return $resolved;
    }

    /**
     * @return array{id_token: string, access_token: string|null}
     */
    public function exchangeCode(
        string $tokenEndpoint,
        string $clientId,
        #[SensitiveParameter] string $clientSecret,
        string $code,
        string $redirectUri,
        #[SensitiveParameter] ?string $codeVerifier,
    ): array {
        $body = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirectUri,
            'client_id' => $clientId,
            'client_secret' => $clientSecret,
        ];

        if (is_string($codeVerifier) && $codeVerifier !== '') {
            $body['code_verifier'] = $codeVerifier;
        }

        $payload = $this->decodeObject($this->execute(
            fn (): string => $this->http->postForm(
                url: $tokenEndpoint,
                data: $body,
                headers: ['Accept' => 'application/json'],
                maxBytes: self::MAX_BYTES,
            ),
        ));

        $idToken = $payload['id_token'] ?? null;
        $accessToken = $payload['access_token'] ?? null;

        if (! is_string($idToken) || $idToken === '') {
            throw new InvalidSignature;
        }

        return [
            'id_token' => $idToken,
            'access_token' => is_string($accessToken) && $accessToken !== '' ? $accessToken : null,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function userinfo(string $endpoint, #[SensitiveParameter] string $accessToken): array
    {
        return $this->decodeObject($this->execute(
            fn (): string => $this->http->get(
                url: $endpoint,
                headers: ['Accept' => 'application/json'],
                bearerToken: $accessToken,
                maxBytes: self::MAX_BYTES,
                sameOriginRedirectsOnly: true,
            ),
        ));
    }

    /**
     * Public signature keys only. Symmetric and private key material is discarded.
     *
     * @return list<array<string, mixed>>
     */
    public function jwks(string $uri): array
    {
        $keys = $this->getJson($uri)['keys'] ?? null;

        if (! is_array($keys)) {
            throw new InvalidSignature;
        }

        $public = [];

        foreach ($keys as $key) {
            if (! is_array($key) || array_is_list($key)) {
                continue;
            }

            $normalized = $this->publicKey($key);

            if ($normalized !== null) {
                $public[] = $normalized;
            }
        }

        return $public;
    }

    /**
     * @param  array<string, mixed>  $document
     */
    private function endpoint(array $document, string $name): string
    {
        $value = $document[$name] ?? null;

        if (! is_string($value) || $value === '') {
            throw new SsoException('The OpenID provider response is invalid.');
        }

        $this->assertAllowedUrl($value);

        return $value;
    }

    /**
     * @return array<string, mixed>
     */
    private function getJson(string $url): array
    {
        return $this->decodeObject($this->execute(
            fn (): string => $this->http->get(
                url: $url,
                headers: ['Accept' => 'application/json'],
                maxBytes: self::MAX_BYTES,
            ),
        ));
    }

    /**
     * @param  callable(): string  $request
     */
    private function execute(callable $request): string
    {
        try {
            return $request();
        } catch (SsoException $exception) {
            throw match ($exception->getCode()) {
                OutboundHttpClient::ERROR_URL_NOT_ALLOWED => new SsoException('The OpenID provider URL is not allowed.', 0, $exception),
                OutboundHttpClient::ERROR_TOO_LARGE => new SsoException('The OpenID provider response is too large.', 0, $exception),
                default => new SsoException('The OpenID provider could not be reached.', 0, $exception),
            };
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeObject(string $body): array
    {
        try {
            $decoded = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new SsoException('The OpenID provider response is invalid.');
        }

        if (! is_array($decoded) || array_is_list($decoded)) {
            throw new SsoException('The OpenID provider response is invalid.');
        }

        $normalized = [];

        foreach ($decoded as $key => $value) {
            if (! is_string($key)) {
                throw new SsoException('The OpenID provider response is invalid.');
            }

            $normalized[$key] = $value;
        }

        return $normalized;
    }

    /**
     * @param  array<mixed, mixed>  $key
     * @return array<string, mixed>|null
     */
    private function publicKey(array $key): ?array
    {
        $type = $key['kty'] ?? null;

        if (! is_string($type) || $type === '' || $type === 'oct') {
            return null;
        }

        foreach (['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'] as $secret) {
            if (array_key_exists($secret, $key)) {
                return null;
            }
        }

        $normalized = [];

        foreach ($key as $name => $value) {
            if (is_string($name)) {
                $normalized[$name] = $value;
            }
        }

        return $normalized;
    }

    private function assertIssuerUrl(string $url): void
    {
        try {
            $this->urls->host($url);
        } catch (SsoException $exception) {
            throw new SsoException('The OpenID provider URL is not allowed.', 0, $exception);
        }
    }

    private function assertAllowedUrl(string $url): void
    {
        try {
            $this->urls->assertAllowed($url);
        } catch (SsoException $exception) {
            throw new SsoException('The OpenID provider URL is not allowed.', 0, $exception);
        }
    }

    /**
     * @return list<string>
     */
    private function allowlistedHostsFor(DiscoveryDocument $document): array
    {
        $urls = array_filter([
            $document->issuer,
            $document->authorizationEndpoint,
            $document->tokenEndpoint,
            $document->jwksUri,
            $document->userinfoEndpoint,
        ], is_string(...));

        $allowlisted = [];

        foreach ($urls as $url) {
            $host = $this->urls->host($url);

            if ($this->urls->isAllowedPrivateHost($host) && ! in_array($host, $allowlisted, true)) {
                $allowlisted[] = $host;
            }
        }

        return $allowlisted;
    }

    private function discoveryCacheKey(string $issuer): string
    {
        return 'gatekeep.oidc.discovery.'.hash('sha256', $issuer);
    }

    private function discoveryCacheSeconds(): int
    {
        $value = config('gatekeep.oidc.discovery_cache_seconds', 3600);
        $seconds = is_numeric($value) ? (int) $value : 3600;

        return max(0, $seconds);
    }

    private function discoveryFromCache(mixed $cached, string $expectedIssuer): ?DiscoveryDocument
    {
        if (! is_array($cached)) {
            return null;
        }

        $issuer = $cached['issuer'] ?? null;
        $authorization = $cached['authorization_endpoint'] ?? null;
        $token = $cached['token_endpoint'] ?? null;
        $jwks = $cached['jwks_uri'] ?? null;
        $userinfo = $cached['userinfo_endpoint'] ?? null;
        $privateHosts = $cached['private_hosts'] ?? [];

        if (
            ! is_string($issuer) || $issuer === ''
            || ! is_string($authorization) || $authorization === ''
            || ! is_string($token) || $token === ''
            || ! is_string($jwks) || $jwks === ''
            || ! is_array($privateHosts)
        ) {
            return null;
        }

        if ($userinfo !== null && (! is_string($userinfo) || $userinfo === '')) {
            return null;
        }

        if (! hash_equals($expectedIssuer, rtrim($issuer, '/'))) {
            return null;
        }

        foreach ($privateHosts as $host) {
            if (! is_string($host) || ! $this->urls->isAllowedPrivateHost($host)) {
                return null;
            }
        }

        try {
            $this->urls->host($issuer);
            $this->urls->host($authorization);
            $this->urls->host($token);
            $this->urls->host($jwks);

            if ($userinfo !== null) {
                $this->urls->host($userinfo);
            }
        } catch (SsoException) {
            return null;
        }

        return new DiscoveryDocument(
            issuer: $issuer,
            authorizationEndpoint: $authorization,
            tokenEndpoint: $token,
            jwksUri: $jwks,
            userinfoEndpoint: $userinfo,
        );
    }
}
