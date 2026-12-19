<?php

declare(strict_types=1);

use Gatekeep\Exceptions\InvalidSignature;
use Gatekeep\Saml\SamlDriver;
use Gatekeep\Saml\SamlSession;
use Gatekeep\Tests\Support\SamlResponseFactory;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\URL;
use OneLogin\Saml2\Utils;

it('clears php-saml static url state after both successful and failed callbacks', function () {
    $readStaticState = static function (): array {
        $state = [];

        foreach (['_protocol', '_host', '_port', '_baseurlpath'] as $property) {
            $reflection = new ReflectionProperty(Utils::class, $property);
            $state[$property] = $reflection->getValue();
        }

        return $state;
    };

    $originalPost = $_POST;
    $originalServer = $_SERVER;

    try {
        URL::forceRootUrl('https://tenant-a.example.test:8443');
        $connection = samlConnection([
            'tenant_key' => 'tenant-a',
            'domains' => ['tenant-a.example.test'],
        ]);

        // Pre-pollute php-saml static URL state (including $_baseurlpath) to prove handleCallback() ignores stale state.
        Utils::setBaseURL('https://stale-worker.example.test:9999/leaked-subpath');

        // Successful callback must reset all static URL overrides in OneLogin\Saml2\Utils.
        $requestId = '_octane-success-1';
        session()->put(SamlSession::requestId($connection->id), $requestId);

        $xml = SamlResponseFactory::xml(samlAssertionOptions($connection, $requestId));
        $request = Request::create(route('gatekeep.saml.acs', $connection), 'POST', [
            'SAMLResponse' => base64_encode($xml),
        ]);

        $user = app(SamlDriver::class)->handleCallback($connection, $request);

        expect($user->email)->toBe('alice@acme.com')
            ->and($readStaticState())->toBe([
                '_protocol' => null,
                '_host' => null,
                '_port' => null,
                '_baseurlpath' => null,
            ]);

        // Failed callback must also reset all static URL overrides in OneLogin\Saml2\Utils.
        URL::forceRootUrl('http://tenant-b.example.test:9000');
        $failedRequestId = '_octane-failure-1';
        session()->put(SamlSession::requestId($connection->id), $failedRequestId);

        $badXml = SamlResponseFactory::xml(samlAssertionOptions($connection, $failedRequestId, [
            'tamperNameId' => 'mallory@evil.test',
        ]));
        $failedRequest = Request::create(route('gatekeep.saml.acs', $connection), 'POST', [
            'SAMLResponse' => base64_encode($badXml),
        ]);

        expect(fn () => app(SamlDriver::class)->handleCallback($connection, $failedRequest))
            ->toThrow(InvalidSignature::class);

        expect($readStaticState())->toBe([
            '_protocol' => null,
            '_host' => null,
            '_port' => null,
            '_baseurlpath' => null,
        ]);
    } finally {
        Utils::setBaseURL('');
        URL::forceRootUrl(null);
        $_POST = $originalPost;
        $_SERVER = $originalServer;
    }
});

it('isolates sequential multi-tenant saml callbacks across different hosts, ports, and schemes', function () {
    $originalPost = $_POST;
    $originalServer = $_SERVER;

    try {
        $driver = app(SamlDriver::class);

        $tenants = [
            [
                'tenant_key' => 'alpha',
                'domain' => 'alpha.example.test',
                'origin' => 'https://alpha.example.test:8443',
                'email' => 'alice@alpha.example.test',
            ],
            [
                'tenant_key' => 'beta',
                'domain' => 'beta.example.test',
                'origin' => 'http://beta.example.test:8080',
                'email' => 'bob@beta.example.test',
            ],
            [
                'tenant_key' => 'gamma',
                'domain' => 'gamma.example.test',
                'origin' => 'https://gamma.example.test',
                'email' => 'carol@gamma.example.test',
            ],
        ];

        $connections = [];

        foreach ($tenants as $tenant) {
            $connections[$tenant['tenant_key']] = samlConnection([
                'tenant_key' => $tenant['tenant_key'],
                'name' => ucfirst($tenant['tenant_key']),
                'domains' => [$tenant['domain']],
            ]);
        }

        // Pre-seed unrelated worker $_SERVER values to confirm they are restored after each request.
        $_SERVER['HTTP_HOST'] = 'worker.internal:8000';
        $_SERVER['SERVER_NAME'] = 'worker.internal';
        $_SERVER['SERVER_PORT'] = '8000';
        $_SERVER['HTTPS'] = 'off';
        $_SERVER['REQUEST_URI'] = '/health';
        $_SERVER['QUERY_STRING'] = '';

        // 1. Tenant Alpha on https + custom port 8443.
        URL::forceRootUrl($tenants[0]['origin']);
        $alphaId = '_octane-alpha-1';
        session()->put(SamlSession::requestId($connections['alpha']->id), $alphaId);
        $alphaXml = SamlResponseFactory::xml(samlAssertionOptions($connections['alpha'], $alphaId, [
            'nameId' => $tenants[0]['email'],
            'email' => $tenants[0]['email'],
        ]));
        $alphaRequest = Request::create(route('gatekeep.saml.acs', $connections['alpha']), 'POST', [
            'SAMLResponse' => base64_encode($alphaXml),
        ]);

        expect($driver->handleCallback($connections['alpha'], $alphaRequest)->email)->toBe('alice@alpha.example.test')
            ->and(Utils::getSelfURLhost())->toBe('http://worker.internal:8000');

        // 2. Interleaved failed callback on a different scheme/host/port must not poison the worker.
        URL::forceRootUrl('https://rogue.example.test:9443');
        $rogueId = '_octane-rogue-1';
        session()->put(SamlSession::requestId($connections['beta']->id), $rogueId);
        $rogueXml = SamlResponseFactory::xml(samlAssertionOptions($connections['beta'], $rogueId, [
            'sign' => false,
        ]));
        $rogueRequest = Request::create(route('gatekeep.saml.acs', $connections['beta']), 'POST', [
            'SAMLResponse' => base64_encode($rogueXml),
        ]);

        expect(fn () => $driver->handleCallback($connections['beta'], $rogueRequest))
            ->toThrow(InvalidSignature::class);
        expect(Utils::getSelfURLhost())->toBe('http://worker.internal:8000');

        // 3. Tenant Beta on http + port 8080 (different scheme, host, and port from Alpha and Rogue).
        URL::forceRootUrl($tenants[1]['origin']);
        $betaId = '_octane-beta-1';
        session()->put(SamlSession::requestId($connections['beta']->id), $betaId);
        $betaXml = SamlResponseFactory::xml(samlAssertionOptions($connections['beta'], $betaId, [
            'nameId' => $tenants[1]['email'],
            'email' => $tenants[1]['email'],
        ]));
        $betaRequest = Request::create(route('gatekeep.saml.acs', $connections['beta']), 'POST', [
            'SAMLResponse' => base64_encode($betaXml),
        ]);

        expect($driver->handleCallback($connections['beta'], $betaRequest)->email)->toBe('bob@beta.example.test')
            ->and(Utils::getSelfURLhost())->toBe('http://worker.internal:8000');

        // 4. Tenant Gamma on https + default port 443.
        URL::forceRootUrl($tenants[2]['origin']);
        $gammaId = '_octane-gamma-1';
        session()->put(SamlSession::requestId($connections['gamma']->id), $gammaId);
        $gammaXml = SamlResponseFactory::xml(samlAssertionOptions($connections['gamma'], $gammaId, [
            'nameId' => $tenants[2]['email'],
            'email' => $tenants[2]['email'],
        ]));
        $gammaRequest = Request::create(route('gatekeep.saml.acs', $connections['gamma']), 'POST', [
            'SAMLResponse' => base64_encode($gammaXml),
        ]);

        expect($driver->handleCallback($connections['gamma'], $gammaRequest)->email)->toBe('carol@gamma.example.test');

        // Confirm Utils reads cleanly from the next request's $_SERVER with zero leftover static state.
        $_SERVER['HTTP_HOST'] = 'clean.example.test';
        $_SERVER['SERVER_NAME'] = 'clean.example.test';
        $_SERVER['SERVER_PORT'] = '443';
        $_SERVER['HTTPS'] = 'on';

        expect(Utils::getSelfProtocol())->toBe('https')
            ->and(Utils::getSelfHost())->toBe('clean.example.test')
            ->and((int) Utils::getSelfPort())->toBe(443)
            ->and(Utils::getSelfURLhost())->toBe('https://clean.example.test');
    } finally {
        Utils::setBaseURL('');
        URL::forceRootUrl(null);
        $_POST = $originalPost;
        $_SERVER = $originalServer;
    }
});
