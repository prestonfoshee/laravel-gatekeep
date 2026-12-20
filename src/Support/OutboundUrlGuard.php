<?php

declare(strict_types=1);

namespace Gatekeep\Support;

use Gatekeep\Contracts\HostResolver;
use Gatekeep\Exceptions\SsoException;

/**
 * Validates outbound HTTPS URLs against SSRF, resolves DNS via HostResolver,
 * and returns CURLOPT_RESOLVE entries pinned to the validated IP addresses.
 */
final class OutboundUrlGuard
{
    public function __construct(private readonly HostResolver $hosts) {}

    public function assertAllowed(string $url): void
    {
        $this->addresses($url);
    }

    /**
     * Resolves and validates a URL once, returning CURLOPT_RESOLVE entries
     * for hostnames (or an empty list when the URL host is already an IP literal).
     *
     * @return list<string>
     */
    public function curlResolve(string $url): array
    {
        $host = $this->host($url);
        $addresses = $this->resolveAddresses($host);

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return [];
        }

        $port = $this->port($url);

        return array_map(
            fn (string $address): string => $this->resolveEntry($host, $port, $address),
            $addresses,
        );
    }

    /**
     * Validated addresses for one HTTPS URL. Resolves the host a single time.
     *
     * @return list<string>
     */
    public function addresses(string $url): array
    {
        return $this->resolveAddresses($this->host($url));
    }

    public function host(string $url): string
    {
        if (preg_match('/[\x00-\x1F\x7F]/', $url) === 1) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        $url = trim($url);

        if ($url === '' || preg_match('/[\s\\\\]/', $url) === 1) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        $parts = parse_url($url);

        if (! is_array($parts)) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        $scheme = $parts['scheme'] ?? null;
        $host = $parts['host'] ?? null;

        if (! is_string($scheme) || strtolower($scheme) !== 'https' || ! is_string($host) || $host === '') {
            throw new SsoException('The outbound URL is not allowed.');
        }

        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        if (isset($parts['port']) && $parts['port'] < 1) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);
        }

        if ($host === '' || str_contains($host, '%')) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        $host = strtolower($host);
        $this->assertHostShape($host);

        return $host;
    }

    public function port(string $url): int
    {
        $parts = parse_url(trim($url));
        $port = is_array($parts) ? ($parts['port'] ?? null) : null;

        if (is_int($port) && $port >= 1) {
            return $port;
        }

        return 443;
    }

    public function isSameOrigin(string $first, string $second): bool
    {
        return $this->host($first) === $this->host($second)
            && $this->port($first) === $this->port($second);
    }

    public function isAllowedPrivateHost(string $host): bool
    {
        $normalized = strtolower(trim($host));

        if (str_starts_with($normalized, '[') && str_ends_with($normalized, ']')) {
            $normalized = substr($normalized, 1, -1);
        }

        return $normalized !== '' && in_array($normalized, $this->allowedPrivateHosts(), true);
    }

    public function resolveRedirect(string $current, string $location): string
    {
        $location = trim($location);

        if ($location === '' || preg_match('/[\s\\\\]/', $location) === 1) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        if (preg_match('/\A[a-z][a-z0-9+.-]*:/i', $location) === 1) {
            return $location;
        }

        if (str_starts_with($location, '//')) {
            return 'https:'.$location;
        }

        $parts = parse_url($current);

        if (! is_array($parts) || ! isset($parts['scheme'], $parts['host'])) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        $origin = $parts['scheme'].'://'.$parts['host'];

        if (isset($parts['port'])) {
            $origin .= ':'.$parts['port'];
        }

        if (str_starts_with($location, '/')) {
            return $origin.$location;
        }

        $path = $parts['path'] ?? '/';
        $directory = str_contains($path, '/') ? substr($path, 0, (int) strrpos($path, '/') + 1) : '/';

        return $origin.$directory.$location;
    }

    /**
     * @return list<string>
     */
    private function resolveAddresses(string $host): array
    {
        $addresses = filter_var($host, FILTER_VALIDATE_IP) !== false
            ? [$host]
            : $this->hosts->addresses($host);

        if ($addresses === []) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        $allowPrivate = $this->isAllowedPrivateHost($host);

        foreach ($addresses as $address) {
            if (filter_var($address, FILTER_VALIDATE_IP) === false) {
                throw new SsoException('The outbound URL is not allowed.');
            }

            if (! $allowPrivate && $this->isBlocked($address)) {
                throw new SsoException('The outbound URL is not allowed.');
            }
        }

        return $addresses;
    }

    private function assertHostShape(string $host): void
    {
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (! $this->isAllowedPrivateHost($host) && $this->isBlocked($host)) {
                throw new SsoException('The outbound URL is not allowed.');
            }

            return;
        }

        if ($host === 'metadata.google.internal') {
            throw new SsoException('The outbound URL is not allowed.');
        }

        if (! $this->isAllowedPrivateHost($host) && in_array($host, ['localhost', 'localhost.localdomain'], true)) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        if (preg_match('/[a-z]/', $host) !== 1) {
            throw new SsoException('The outbound URL is not allowed.');
        }

        if (preg_match('/\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $host) !== 1) {
            throw new SsoException('The outbound URL is not allowed.');
        }
    }

    /**
     * @return list<string>
     */
    private function allowedPrivateHosts(): array
    {
        $configured = config('gatekeep.outbound.allowed_private_hosts', []);

        if (! is_array($configured)) {
            return [];
        }

        $allowed = [];

        foreach ($configured as $entry) {
            if (! is_string($entry)) {
                continue;
            }

            $normalized = strtolower(trim($entry));

            if (str_starts_with($normalized, '[') && str_ends_with($normalized, ']')) {
                $normalized = substr($normalized, 1, -1);
            }

            if ($normalized !== '') {
                $allowed[] = $normalized;
            }
        }

        return $allowed;
    }

    private function resolveEntry(string $host, int $port, string $address): string
    {
        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return $host.':'.$port.':['.$address.']';
        }

        return $host.':'.$port.':'.$address;
    }

    private function isBlocked(string $address): bool
    {
        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $number = $this->ipv4Number($address);

            return $number === null || $this->ipv4Blocked($number);
        }

        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return $this->ipv6Blocked($address);
        }

        return true;
    }

    private function ipv4Blocked(int $ip): bool
    {
        return $this->inIpv4Cidr($ip, '0.0.0.0', 8)
            || $this->inIpv4Cidr($ip, '10.0.0.0', 8)
            || $this->inIpv4Cidr($ip, '100.64.0.0', 10)
            || $this->inIpv4Cidr($ip, '127.0.0.0', 8)
            || $this->inIpv4Cidr($ip, '169.254.0.0', 16)
            || $this->inIpv4Cidr($ip, '172.16.0.0', 12)
            || $this->inIpv4Cidr($ip, '192.0.0.0', 24)
            || $this->inIpv4Cidr($ip, '192.168.0.0', 16)
            || $this->inIpv4Cidr($ip, '198.18.0.0', 15)
            || $this->inIpv4Cidr($ip, '224.0.0.0', 4)
            || $this->inIpv4Cidr($ip, '240.0.0.0', 4);
    }

    private function ipv6Blocked(string $address): bool
    {
        $packed = inet_pton($address);

        if ($packed === false || strlen($packed) !== 16) {
            return true;
        }

        $mapped = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff";

        if (str_starts_with($packed, $mapped)) {
            $ipv4 = inet_ntop(substr($packed, 12));

            if (! is_string($ipv4)) {
                return true;
            }

            $number = $this->ipv4Number($ipv4);

            return $number === null || $this->ipv4Blocked($number);
        }

        return $this->inIpv6Cidr($packed, '::', 96)
            || $this->inIpv6Cidr($packed, '64:ff9b::', 96)
            || $this->inIpv6Cidr($packed, '::ffff:0:0:0', 96)
            || $this->inIpv6Cidr($packed, 'fc00::', 7)
            || $this->inIpv6Cidr($packed, 'fe80::', 10)
            || $this->inIpv6Cidr($packed, 'fec0::', 10)
            || $this->inIpv6Cidr($packed, 'ff00::', 8);
    }

    private function inIpv4Cidr(int $ip, string $network, int $bits): bool
    {
        $base = $this->ipv4Number($network);

        if ($base === null) {
            return true;
        }

        $mask = $this->mask($bits);

        return ($ip & $mask) === ($base & $mask);
    }

    private function inIpv6Cidr(string $packed, string $network, int $bits): bool
    {
        $base = inet_pton($network);

        if ($base === false || strlen($base) !== 16) {
            return true;
        }

        $fullBytes = intdiv($bits, 8);
        $remainingBits = $bits % 8;

        if ($fullBytes > 0 && substr($packed, 0, $fullBytes) !== substr($base, 0, $fullBytes)) {
            return false;
        }

        if ($remainingBits === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $remainingBits)) & 0xFF;

        return (ord($packed[$fullBytes]) & $mask) === (ord($base[$fullBytes]) & $mask);
    }

    private function mask(int $bits): int
    {
        if ($bits <= 0) {
            return 0;
        }

        if ($bits >= 32) {
            return 0xFFFFFFFF;
        }

        return (~((1 << (32 - $bits)) - 1)) & 0xFFFFFFFF;
    }

    private function ipv4Number(string $ip): ?int
    {
        $packed = inet_pton($ip);

        if ($packed === false || strlen($packed) !== 4) {
            return null;
        }

        $unpacked = unpack('N', $packed);

        if ($unpacked === false || ! isset($unpacked[1]) || ! is_int($unpacked[1])) {
            return null;
        }

        return $unpacked[1];
    }
}
