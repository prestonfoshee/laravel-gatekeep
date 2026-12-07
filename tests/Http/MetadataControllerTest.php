<?php

declare(strict_types=1);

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
