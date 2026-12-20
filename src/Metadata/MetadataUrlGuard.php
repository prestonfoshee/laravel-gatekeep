<?php

declare(strict_types=1);

namespace Gatekeep\Metadata;

use Gatekeep\Contracts\HostResolver;
use Gatekeep\Exceptions\MetadataImportException;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Support\OutboundUrlGuard;

/**
 * Backward-compatible metadata URL guard delegating to OutboundUrlGuard
 * and translating rejections into MetadataImportException.
 */
final class MetadataUrlGuard
{
    private readonly OutboundUrlGuard $guard;

    public function __construct(HostResolver $hosts)
    {
        $this->guard = new OutboundUrlGuard($hosts);
    }

    public function assertFetchable(string $url): void
    {
        $this->addresses($url);
    }

    /**
     * Validated addresses for one HTTPS URL. Resolves the host a single time.
     *
     * @return list<string>
     */
    public function addresses(string $url): array
    {
        try {
            return $this->guard->addresses($url);
        } catch (SsoException $exception) {
            throw new MetadataImportException('The metadata URL is not allowed.', 0, $exception);
        }
    }

    /**
     * Resolves and validates a URL once, returning CURLOPT_RESOLVE entries
     * for hostnames (or an empty list when the URL host is already an IP literal).
     *
     * @return list<string>
     */
    public function curlResolve(string $url): array
    {
        try {
            return $this->guard->curlResolve($url);
        } catch (SsoException $exception) {
            throw new MetadataImportException('The metadata URL is not allowed.', 0, $exception);
        }
    }

    public function host(string $url): string
    {
        try {
            return $this->guard->host($url);
        } catch (SsoException $exception) {
            throw new MetadataImportException('The metadata URL is not allowed.', 0, $exception);
        }
    }

    public function port(string $url): int
    {
        return $this->guard->port($url);
    }

    public function resolveRedirect(string $current, string $location): string
    {
        try {
            return $this->guard->resolveRedirect($current, $location);
        } catch (SsoException $exception) {
            throw new MetadataImportException('The metadata URL is not allowed.', 0, $exception);
        }
    }
}
