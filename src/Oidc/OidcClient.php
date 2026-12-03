<?php

declare(strict_types=1);

namespace Gatekeep\Oidc;

use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Exceptions\IssuerMismatch;
use Gatekeep\Exceptions\SsoException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use JsonException;
use SensitiveParameter;
use Throwable;

/**
 * Discovery, token, userinfo, and JWKS calls. Every request goes through Laravel's HTTP client.
 */
final class OidcClient
{
    private const MAX_BYTES = 262144;

    public function discover(string $issuer): DiscoveryDocument
    {
        $issuer = rtrim(trim($issuer), '/');
        $this->assertPublicHttps($issuer);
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
            $this->assertPublicHttps($userinfo);
        }

        return new DiscoveryDocument(
            issuer: $discovered,
            authorizationEndpoint: $this->endpoint($document, 'authorization_endpoint'),
            tokenEndpoint: $this->endpoint($document, 'token_endpoint'),
            jwksUri: $this->endpoint($document, 'jwks_uri'),
            userinfoEndpoint: $userinfo,
        );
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
        $this->assertPublicHttps($tokenEndpoint);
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

        try {
            $response = $this->pending()->asForm()->post($tokenEndpoint, $body);
        } catch (Throwable) {
            throw new SsoException('The OpenID provider could not be reached.');
        }

        $payload = $this->object($response);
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
        $this->assertPublicHttps($endpoint);

        try {
            $response = $this->pending()->withToken($accessToken)->get($endpoint);
        } catch (Throwable) {
            throw new SsoException('The OpenID provider could not be reached.');
        }

        return $this->object($response);
    }

    /**
     * Public signature keys only. Symmetric and private key material is discarded.
     *
     * @return list<array<string, mixed>>
     */
    public function jwks(string $uri): array
    {
        $this->assertPublicHttps($uri);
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

        $this->assertPublicHttps($value);

        return $value;
    }

    /**
     * @return array<string, mixed>
     */
    private function getJson(string $url): array
    {
        $this->assertPublicHttps($url);

        try {
            $response = $this->pending()->get($url);
        } catch (Throwable) {
            throw new SsoException('The OpenID provider could not be reached.');
        }

        return $this->object($response);
    }

    /**
     * @return array<string, mixed>
     */
    private function object(Response $response): array
    {
        if (! $response->successful()) {
            throw new SsoException('The OpenID provider could not be reached.');
        }

        $body = $response->body();

        if (strlen($body) > self::MAX_BYTES) {
            throw new SsoException('The OpenID provider response is too large.');
        }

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

    private function pending(): PendingRequest
    {
        return Http::withOptions([
            'timeout' => 10,
            'connect_timeout' => 5,
        ])->acceptJson()->withoutRedirecting();
    }

    private function assertPublicHttps(string $url): void
    {
        if (preg_match('/[\s\\\\]/', $url) === 1) {
            throw new SsoException('The OpenID provider URL is not allowed.');
        }

        $parts = parse_url($url);

        if (! is_array($parts)) {
            throw new SsoException('The OpenID provider URL is not allowed.');
        }

        $scheme = $parts['scheme'] ?? null;
        $host = $parts['host'] ?? null;

        if ($scheme !== 'https' || ! is_string($host) || $host === '' || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new SsoException('The OpenID provider URL is not allowed.');
        }

        $host = strtolower(trim($host, '[]'));

        if (in_array($host, ['localhost', 'localhost.localdomain', 'metadata.google.internal'], true)) {
            throw new SsoException('The OpenID provider URL is not allowed.');
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $public = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);

            if ($public === false) {
                throw new SsoException('The OpenID provider URL is not allowed.');
            }

            return;
        }

        if (preg_match('/[a-z]/', $host) !== 1) {
            throw new SsoException('The OpenID provider URL is not allowed.');
        }
    }
}
