<?php

declare(strict_types=1);

namespace Gatekeep\Oidc;

use Illuminate\Support\Facades\Cache;

final class JwksCache
{
    public function __construct(private readonly OidcClient $client) {}

    /**
     * @return list<array<string, mixed>>
     */
    public function get(string $uri): array
    {
        $cached = $this->normalize(Cache::get($this->key($uri)));

        if ($cached !== null) {
            return $cached;
        }

        return $this->refresh($uri);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function refresh(string $uri): array
    {
        $keys = $this->client->jwks($uri);
        Cache::put($this->key($uri), $keys, $this->ttl());

        return $keys;
    }

    private function key(string $uri): string
    {
        return 'gatekeep.oidc.jwks.'.hash('sha256', $uri);
    }

    private function ttl(): int
    {
        $value = config('gatekeep.oidc.jwks_cache_seconds', 3600);
        $seconds = is_numeric($value) ? (int) $value : 3600;

        return max(1, $seconds);
    }

    /**
     * @return list<array<string, mixed>>|null
     */
    private function normalize(mixed $cached): ?array
    {
        if (! is_array($cached)) {
            return null;
        }

        $keys = [];

        foreach ($cached as $key) {
            if (! is_array($key) || array_is_list($key)) {
                return null;
            }

            $normalized = [];

            foreach ($key as $name => $value) {
                if (! is_string($name)) {
                    return null;
                }

                $normalized[$name] = $value;
            }

            $keys[] = $normalized;
        }

        return $keys;
    }
}
