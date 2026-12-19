<?php

declare(strict_types=1);

namespace Gatekeep\Saml;

use Carbon\CarbonImmutable;
use DOMComment;
use DOMDocument;
use Gatekeep\Contracts\AttributeMapper;
use Gatekeep\Contracts\ProtocolDriver;
use Gatekeep\Contracts\ReplayGuard;
use Gatekeep\Enums\Protocol;
use Gatekeep\Exceptions\ExpiredAssertion;
use Gatekeep\Exceptions\InResponseToMismatch;
use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Exceptions\ReplayDetected;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Support\SafeRedirect;
use Gatekeep\ValueObjects\LoginIntent;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use OneLogin\Saml2\Auth;
use OneLogin\Saml2\Error;
use OneLogin\Saml2\Utils;
use Throwable;

final class SamlDriver implements ProtocolDriver
{
    public function __construct(
        private readonly SamlSettingsFactory $settings,
        private readonly SamlErrorMapper $errors,
        private readonly ReplayGuard $replay,
        private readonly SafeRedirect $redirects,
        private readonly AttributeMapper $attributes,
    ) {}

    public function protocol(): Protocol
    {
        return Protocol::Saml;
    }

    public function redirect(SsoConnection $connection, LoginIntent $intent): RedirectResponse
    {
        $auth = $this->auth($connection);
        $returnTo = $this->redirects->sanitize($intent->returnTo ?? $intent->relayState);
        $relayState = $returnTo ?? $this->home();

        try {
            $url = $auth->login(
                returnTo: $relayState,
                parameters: [],
                forceAuthn: $intent->forceAuthn,
                isPassive: false,
                stay: true,
            );
        } catch (Error $exception) {
            throw $this->errors->map($exception);
        }

        if ($url === '') {
            throw new SsoException('The SSO connection is not configured for SAML.');
        }

        $requestId = $auth->getLastRequestID();

        if ($requestId === '') {
            throw new SsoException('The SSO connection is not configured for SAML.');
        }

        session()->put(SamlSession::requestId($connection->id), $requestId);

        if ($returnTo !== null) {
            session()->put(SamlSession::returnTo($connection->id), $returnTo);
        } else {
            session()->forget(SamlSession::returnTo($connection->id));
        }

        return redirect()->away($url);
    }

    public function handleCallback(SsoConnection $connection, Request $request): SsoUser
    {
        $stored = session()->pull(SamlSession::requestId($connection->id));
        $requestId = is_string($stored) && $stored !== '' ? $stored : null;

        // Unsolicited responses are accepted only when this connection allows IdP-initiated
        // login, and only when they omit InResponseTo. OneLogin rejects a response that
        // carries InResponseTo while no request id is supplied.
        if ($requestId === null && ! $this->allowsIdpInitiated($connection)) {
            throw new InResponseToMismatch;
        }

        $payload = $request->input('SAMLResponse');

        if (! is_string($payload) || $payload === '') {
            throw new InvalidSignature;
        }

        $auth = $this->auth($connection);
        $previousPost = $_POST;
        $server = null;

        try {
            $server = $this->alignToolkitUrl($request);
            $_POST['SAMLResponse'] = $payload;

            $relayState = $request->input('RelayState');

            if (is_string($relayState)) {
                $_POST['RelayState'] = $relayState;
            }

            try {
                $auth->processResponse($requestId);
            } catch (Throwable $exception) {
                throw $this->errors->map($exception);
            }

            if (! $auth->isAuthenticated()) {
                $exception = $auth->getLastErrorException();

                throw $this->errors->map($exception ?? new SsoException);
            }

            $xml = $auth->getLastResponseXML();

            if (! is_string($xml) || $xml === '') {
                throw new InvalidSignature;
            }

            $this->rejectUnsafeNameId($xml);
            $this->assertWithinConfiguredSkew($xml, $auth->getLastAssertionNotOnOrAfter());
            $this->claimAssertion($connection, $auth);

            return $this->userFrom($connection, $auth);
        } finally {
            $_POST = $previousPost;

            if ($server !== null) {
                $this->restoreServer($server);
            }
        }
    }

    public function metadata(SsoConnection $connection): Response
    {
        $auth = $this->auth($connection);

        try {
            $xml = $auth->getSettings()->getSPMetadata();
            $errors = $auth->getSettings()->validateMetadata($xml);
        } catch (Error $exception) {
            throw $this->errors->map($exception);
        }

        if ($errors !== []) {
            throw new SsoException('Service provider metadata is invalid.');
        }

        return response($xml, 200, ['Content-Type' => 'application/samlmetadata+xml']);
    }

    private function auth(SsoConnection $connection): Auth
    {
        try {
            return new Auth($this->settings->forConnection($connection));
        } catch (Error $exception) {
            throw $this->errors->map($exception);
        }
    }

    private function claimAssertion(SsoConnection $connection, Auth $auth): void
    {
        $assertionId = $auth->getLastAssertionId();

        if ($assertionId === '') {
            throw new InvalidSignature;
        }

        $expiresAt = CarbonImmutable::createFromTimestamp($auth->getLastAssertionNotOnOrAfter())
            ->addSeconds($this->clockSkew());

        if (! $this->replay->claim($connection->id, $assertionId, $expiresAt)) {
            throw new ReplayDetected;
        }
    }

    private function assertWithinConfiguredSkew(string $xml, int $acceptedNotOnOrAfter): void
    {
        $skew = $this->clockSkew();
        $now = time();
        $document = $this->document($xml);

        foreach ($document->getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'Conditions') as $conditions) {
            $this->assertWindow(
                $this->timestamp($conditions->getAttribute('NotBefore')),
                $this->timestamp($conditions->getAttribute('NotOnOrAfter')),
                $now,
                $skew,
            );
        }

        $this->assertWindow(null, $acceptedNotOnOrAfter, $now, $skew);
    }

    private function assertWindow(?int $notBefore, ?int $notOnOrAfter, int $now, int $skew): void
    {
        if ($notBefore !== null && $notBefore > $now + $skew) {
            throw new ExpiredAssertion('The SSO response is not valid yet.');
        }

        if ($notOnOrAfter !== null && $notOnOrAfter + $skew <= $now) {
            throw new ExpiredAssertion;
        }
    }

    private function timestamp(string $value): ?int
    {
        if ($value === '') {
            return null;
        }

        try {
            return Utils::parseSAML2Time($value);
        } catch (Throwable) {
            throw new SsoException;
        }
    }

    private function rejectUnsafeNameId(string $xml): void
    {
        $document = $this->document($xml);

        if ($document->doctype !== null) {
            throw new InvalidSignature;
        }

        foreach ($document->getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'NameID') as $nameId) {
            foreach ($nameId->childNodes as $child) {
                if ($child instanceof DOMComment) {
                    throw new InvalidSignature;
                }
            }
        }
    }

    private function document(string $xml): DOMDocument
    {
        $document = new DOMDocument;
        $internal = libxml_use_internal_errors(true);
        $loaded = $document->loadXML($xml, LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($internal);

        if ($loaded !== true) {
            throw new InvalidSignature;
        }

        return $document;
    }

    private function userFrom(SsoConnection $connection, Auth $auth): SsoUser
    {
        $nameId = $auth->getNameId();

        if ($nameId === '') {
            throw new InvalidSignature;
        }

        /** @var array<array-key, mixed> $attributes */
        $attributes = $auth->getAttributes();
        $mapped = $this->attributes->map($connection, $attributes);

        return new SsoUser(
            id: $nameId,
            email: $mapped->email ?? $nameId,
            firstName: $mapped->firstName,
            lastName: $mapped->lastName,
            groups: $mapped->groups,
            raw: $attributes,
        );
    }

    /**
     * php-saml compares Destination to the PHP request URL, not the Laravel request.
     *
     * @return array<string, string|null>
     */
    private function alignToolkitUrl(Request $request): array
    {
        $backup = [];

        foreach (['HTTP_HOST', 'SERVER_NAME', 'SERVER_PORT', 'HTTPS', 'REQUEST_URI', 'QUERY_STRING'] as $key) {
            $current = $_SERVER[$key] ?? null;
            $backup[$key] = is_string($current) ? $current : null;
        }

        $scheme = $request->getScheme();
        $host = $request->getHost();
        $httpHost = $request->getHttpHost();
        $port = $request->getPort();
        $isSecure = $request->isSecure();
        $requestUri = $request->getRequestUri();
        $queryString = (string) ($request->getQueryString() ?? '');

        // Clear any pre-existing php-saml static URL state (including $_baseurlpath) before aligning to this request.
        Utils::setBaseURL('');
        Utils::setSelfProtocol($scheme);
        Utils::setSelfHost($host);
        Utils::setSelfPort($port);

        $_SERVER['HTTP_HOST'] = $httpHost;
        $_SERVER['SERVER_NAME'] = $host;
        $_SERVER['SERVER_PORT'] = (string) $port;
        $_SERVER['HTTPS'] = $isSecure ? 'on' : 'off';
        $_SERVER['REQUEST_URI'] = $requestUri;
        $_SERVER['QUERY_STRING'] = $queryString;

        return $backup;
    }

    /**
     * @param  array<string, string|null>  $backup
     */
    private function restoreServer(array $backup): void
    {
        // Clears php-saml's static protocol, host, port, and baseurlpath so Octane workers do not leak URL state.
        Utils::setBaseURL('');

        foreach ($backup as $key => $value) {
            if ($value === null) {
                unset($_SERVER[$key]);

                continue;
            }

            $_SERVER[$key] = $value;
        }
    }

    private function allowsIdpInitiated(SsoConnection $connection): bool
    {
        $override = $connection->config['allow_idp_initiated'] ?? null;

        if (is_bool($override)) {
            return $override;
        }

        return config('gatekeep.saml.allow_idp_initiated') === true;
    }

    private function clockSkew(): int
    {
        $skew = config('gatekeep.saml.clock_skew_seconds', 120);
        $skew = is_numeric($skew) ? (int) $skew : 120;

        return max(0, $skew);
    }

    private function home(): string
    {
        $home = config('gatekeep.home', '/dashboard');
        $safe = $this->redirects->sanitize(is_string($home) ? $home : null);

        return $safe ?? '/';
    }
}
