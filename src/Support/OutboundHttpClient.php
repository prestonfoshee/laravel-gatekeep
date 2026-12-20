<?php

declare(strict_types=1);

namespace Gatekeep\Support;

use Gatekeep\Exceptions\SsoException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use SensitiveParameter;
use Throwable;

/**
 * Single outbound HTTPS execution boundary shared by metadata import and OIDC calls.
 * Enforces OutboundUrlGuard validation, CURLOPT_RESOLVE IP pinning, explicit redirect
 * policies, and bounded PSR-7 stream reading.
 */
final class OutboundHttpClient
{
    public const ERROR_URL_NOT_ALLOWED = 1;

    public const ERROR_TOO_LARGE = 2;

    public const ERROR_UNREACHABLE = 3;

    /**
     * Standard HTTP redirect status codes that carry a Location target.
     *
     * @var list<int>
     */
    private const REDIRECT_STATUSES = [301, 302, 303, 307, 308];

    private const DEFAULT_MAX_BYTES = 262144;

    private const DEFAULT_MAX_REDIRECTS = 3;

    public function __construct(private readonly OutboundUrlGuard $urls) {}

    /**
     * Sends a GET request, re-validating redirects up to $maxRedirects hops.
     * Credential-bearing requests are restricted to same-origin redirects.
     *
     * @param  array<string, string>  $headers
     */
    public function get(
        string $url,
        array $headers = [],
        #[SensitiveParameter] ?string $bearerToken = null,
        int $maxBytes = self::DEFAULT_MAX_BYTES,
        int $maxRedirects = self::DEFAULT_MAX_REDIRECTS,
        bool $sameOriginRedirectsOnly = false,
    ): string {
        $limit = max(1, $maxBytes);
        $hasCredentials = ($bearerToken !== null && $bearerToken !== '') || $this->hasAuthorizationHeader($headers);
        $sameOriginOnly = $sameOriginRedirectsOnly || $hasCredentials;

        $response = $this->sendWithRedirects(
            url: trim($url),
            send: static function (PendingRequest $pending, string $target) use ($headers, $bearerToken): Response {
                if ($headers !== []) {
                    $pending = $pending->withHeaders($headers);
                }

                if ($bearerToken !== null && $bearerToken !== '') {
                    $pending = $pending->withToken($bearerToken);
                }

                return $pending->get($target);
            },
            maxBytes: $limit,
            redirectsRemaining: max(0, $maxRedirects),
            sameOriginRedirectsOnly: $sameOriginOnly,
            seen: [],
        );

        return $this->readSuccessfulBody($response, $limit);
    }

    /**
     * Sends a form-encoded POST request. Redirects are rejected outright so POST
     * bodies and credentials are never replayed or forwarded to another target.
     *
     * @param  array<string, mixed>  $data
     * @param  array<string, string>  $headers
     */
    public function postForm(
        string $url,
        #[SensitiveParameter] array $data,
        array $headers = [],
        int $maxBytes = self::DEFAULT_MAX_BYTES,
    ): string {
        $limit = max(1, $maxBytes);

        $response = $this->sendWithRedirects(
            url: trim($url),
            send: static function (PendingRequest $pending, string $target) use ($data, $headers): Response {
                if ($headers !== []) {
                    $pending = $pending->withHeaders($headers);
                }

                return $pending->asForm()->post($target, $data);
            },
            maxBytes: $limit,
            redirectsRemaining: 0,
            sameOriginRedirectsOnly: true,
            seen: [],
        );

        return $this->readSuccessfulBody($response, $limit);
    }

    /**
     * @param  callable(PendingRequest, string): Response  $send
     * @param  array<string, true>  $seen
     */
    private function sendWithRedirects(
        string $url,
        callable $send,
        int $maxBytes,
        int $redirectsRemaining,
        bool $sameOriginRedirectsOnly,
        array $seen,
    ): Response {
        if (isset($seen[$url])) {
            throw new SsoException('The outbound URL is not allowed.', self::ERROR_URL_NOT_ALLOWED);
        }

        $seen[$url] = true;
        $resolve = $this->curlResolve($url);
        $tooLarge = false;
        $pending = $this->pending($resolve, $maxBytes, $tooLarge);

        try {
            $response = $send($pending, $url);
        } catch (SsoException $exception) {
            throw $exception;
        } catch (Throwable $exception) {
            if ($tooLarge) {
                throw new SsoException('The outbound response is too large.', self::ERROR_TOO_LARGE, $exception);
            }

            throw new SsoException('The outbound request failed.', self::ERROR_UNREACHABLE, $exception);
        }

        if (in_array($response->status(), self::REDIRECT_STATUSES, true)) {
            if ($redirectsRemaining <= 0) {
                throw new SsoException('The outbound URL is not allowed.', self::ERROR_URL_NOT_ALLOWED);
            }

            $location = $response->header('Location');

            if ($location === '') {
                throw new SsoException('The outbound URL is not allowed.', self::ERROR_URL_NOT_ALLOWED);
            }

            $target = $this->resolveRedirect($url, $location);

            if ($sameOriginRedirectsOnly && ! $this->isSameOrigin($url, $target)) {
                throw new SsoException('The outbound URL is not allowed.', self::ERROR_URL_NOT_ALLOWED);
            }

            return $this->sendWithRedirects(
                url: $target,
                send: $send,
                maxBytes: $maxBytes,
                redirectsRemaining: $redirectsRemaining - 1,
                sameOriginRedirectsOnly: $sameOriginRedirectsOnly,
                seen: $seen,
            );
        }

        return $response;
    }

    private function readSuccessfulBody(Response $response, int $maxBytes): string
    {
        if (! $response->successful()) {
            throw new SsoException('The outbound request failed.', self::ERROR_UNREACHABLE);
        }

        $length = $response->header('Content-Length');

        if ($length !== '' && ctype_digit($length) && (int) $length > $maxBytes) {
            throw new SsoException('The outbound response is too large.', self::ERROR_TOO_LARGE);
        }

        $stream = $response->toPsrResponse()->getBody();
        $size = $stream->getSize();

        if ($size !== null && $size > $maxBytes) {
            throw new SsoException('The outbound response is too large.', self::ERROR_TOO_LARGE);
        }

        if ($stream->isSeekable()) {
            $stream->rewind();
        }

        $body = '';

        while (! $stream->eof()) {
            $chunk = $stream->read(8192);

            if ($chunk === '') {
                break;
            }

            $body .= $chunk;

            if (strlen($body) > $maxBytes) {
                throw new SsoException('The outbound response is too large.', self::ERROR_TOO_LARGE);
            }
        }

        return $body;
    }

    /**
     * @param  list<string>  $resolve
     */
    private function pending(array $resolve, int $maxBytes, bool &$tooLarge): PendingRequest
    {
        $options = [
            'timeout' => 10,
            'connect_timeout' => 5,
            'progress' => static function (mixed $downloadTotal, mixed $downloaded) use ($maxBytes, &$tooLarge): void {
                if (
                    (is_numeric($downloadTotal) && (int) $downloadTotal > $maxBytes)
                    || (is_numeric($downloaded) && (int) $downloaded > $maxBytes)
                ) {
                    $tooLarge = true;

                    throw new SsoException('The outbound response is too large.', self::ERROR_TOO_LARGE);
                }
            },
        ];

        if ($resolve !== []) {
            $options['curl'] = [
                CURLOPT_RESOLVE => $resolve,
            ];
        }

        return Http::withOptions($options)->withoutRedirecting();
    }

    /**
     * @return list<string>
     */
    private function curlResolve(string $url): array
    {
        try {
            return $this->urls->curlResolve($url);
        } catch (SsoException $exception) {
            throw new SsoException('The outbound URL is not allowed.', self::ERROR_URL_NOT_ALLOWED, $exception);
        }
    }

    private function resolveRedirect(string $current, string $location): string
    {
        try {
            return $this->urls->resolveRedirect($current, $location);
        } catch (SsoException $exception) {
            throw new SsoException('The outbound URL is not allowed.', self::ERROR_URL_NOT_ALLOWED, $exception);
        }
    }

    private function isSameOrigin(string $first, string $second): bool
    {
        try {
            return $this->urls->isSameOrigin($first, $second);
        } catch (SsoException $exception) {
            throw new SsoException('The outbound URL is not allowed.', self::ERROR_URL_NOT_ALLOWED, $exception);
        }
    }

    /**
     * @param  array<string, string>  $headers
     */
    private function hasAuthorizationHeader(array $headers): bool
    {
        foreach (array_keys($headers) as $name) {
            if (strtolower($name) === 'authorization') {
                return true;
            }
        }

        return false;
    }
}
