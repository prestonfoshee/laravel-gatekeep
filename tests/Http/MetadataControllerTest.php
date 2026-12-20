<?php

declare(strict_types=1);

use Gatekeep\Contracts\ProtocolDriver;
use Gatekeep\Enums\Protocol;
use Gatekeep\Facades\Gatekeep;
use Gatekeep\Models\SsoConnection;
use Gatekeep\ValueObjects\LoginIntent;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

it('returns not found for a missing or non-saml connection', function () {
    $oidc = oidcConnection();

    $this->get('/sso/saml/missing/metadata')->assertNotFound();
    $this->get('/sso/saml/'.$oidc->id.'/metadata')->assertNotFound();
});

it('returns the saml failure when metadata cannot be built', function () {
    $connection = ssoConnection([
        'config' => [],
    ]);

    $this->get('/sso/saml/'.$connection->id.'/metadata')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');
});

it('returns 404 json when the resolved driver returns null for metadata', function () {
    $connection = samlConnection();

    Gatekeep::extend('saml', fn (): ProtocolDriver => new class implements ProtocolDriver
    {
        public function protocol(): Protocol
        {
            return Protocol::Saml;
        }

        public function redirect(SsoConnection $connection, LoginIntent $intent): RedirectResponse
        {
            return redirect()->away('https://idp.acme.test/sso');
        }

        public function handleCallback(SsoConnection $connection, Request $request): SsoUser
        {
            return new SsoUser(
                id: 'sub-1',
                email: 'alice@acme.com',
                firstName: null,
                lastName: null,
                groups: [],
                raw: [],
            );
        }

        public function metadata(SsoConnection $connection): ?Response
        {
            return null;
        }
    });

    $this->get('/sso/saml/'.$connection->id.'/metadata')
        ->assertNotFound()
        ->assertJsonPath('message', 'Metadata is not available for this connection.');
});

it('rejects metadata when the resolved driver is not a ProtocolDriver', function () {
    $connection = samlConnection();
    Gatekeep::extend('saml', fn (): stdClass => new stdClass);

    $this->get('/sso/saml/'.$connection->id.'/metadata')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');
});
