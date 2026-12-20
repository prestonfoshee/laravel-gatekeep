<?php

declare(strict_types=1);

use Illuminate\Foundation\Http\Middleware\ConvertEmptyStringsToNull;
use Illuminate\Support\Facades\URL;

beforeEach(function () {
    config()->set('app.url', 'http://localhost');
    URL::forceRootUrl('http://localhost');
});

it('redirects a known email domain to the connection login', function () {
    $connection = samlConnection();

    $response = $this->post('/sso/discover', [
        'email' => 'Alice@ACME.com',
        'return_to' => '/account',
    ]);

    $response->assertRedirect(route('gatekeep.login', [
        'connection' => $connection,
        'return_to' => '/account',
    ]));
});

it('returns no sso when the domain has no enabled connection', function () {
    samlConnection(['enabled' => false]);

    $response = $this->post('/sso/discover', [
        'email' => 'alice@acme.com',
    ]);

    $response->assertStatus(422);
    $response->assertJsonPath('message', 'no SSO');
});

it('returns no sso when the subdomain has no enabled connection', function () {
    config()->set('gatekeep.subdomain.base_domain', 'app.test');

    $this->post('/sso/discover', [], ['Host' => 'lonely.app.test'])
        ->assertStatus(422)
        ->assertJsonPath('message', 'no SSO');
});

it('returns no sso for an unknown email', function () {
    samlConnection();

    $this->post('/sso/discover', [
        'email' => 'ada@unknown.test',
    ])->assertStatus(422)->assertJsonPath('message', 'no SSO');
});

it('returns no sso when the submitted email domain does not match the resolved tenant connections', function () {
    config()->set('gatekeep.subdomain.base_domain', 'app.test');
    samlConnection([
        'tenant_key' => 'acme',
        'domains' => ['acme.com'],
    ]);

    $this->post('http://acme.app.test/sso/discover', [
        'email' => 'outsider@other.test',
    ])
        ->assertStatus(422)
        ->assertJsonPath('message', 'no SSO');
});

it('returns no sso when the matching domain connection is disabled on a resolved tenant with another enabled connection', function () {
    config()->set('gatekeep.subdomain.base_domain', 'app.test');
    samlConnection([
        'tenant_key' => 'acme',
        'name' => 'Acme Primary',
        'enabled' => true,
        'domains' => ['acme.com'],
    ]);
    samlConnection([
        'tenant_key' => 'acme',
        'name' => 'Acme Disabled',
        'enabled' => false,
        'domains' => ['beta.com'],
    ]);

    $this->post('http://acme.app.test/sso/discover', [
        'email' => 'alice@beta.com',
    ])
        ->assertStatus(422)
        ->assertJsonPath('message', 'no SSO');
});

it('returns no sso for a malformed or blank email on a resolved tenant', function () {
    config()->set('gatekeep.subdomain.base_domain', 'app.test');
    samlConnection([
        'tenant_key' => 'acme',
        'domains' => ['acme.com'],
    ]);

    foreach (['not-an-email', 'alice@', 'alice@bad domain.com'] as $email) {
        $this->post('http://acme.app.test/sso/discover', [
            'email' => $email,
        ])
            ->assertStatus(422)
            ->assertJsonPath('message', 'no SSO');
    }

    $this->withoutMiddleware(ConvertEmptyStringsToNull::class)
        ->post('http://acme.app.test/sso/discover', [
            'email' => '   ',
        ])
        ->assertStatus(422)
        ->assertJsonPath('message', 'no SSO');
});

it('returns no sso for non-string email inputs on a resolved tenant', function () {
    config()->set('gatekeep.subdomain.base_domain', 'app.test');
    samlConnection([
        'tenant_key' => 'acme',
        'domains' => ['acme.com'],
    ]);

    $this->post('http://acme.app.test/sso/discover', [
        'email' => ['outsider@other.test'],
    ])
        ->assertStatus(422)
        ->assertJsonPath('message', 'no SSO');

    $this->postJson('http://acme.app.test/sso/discover', [
        'email' => 123,
    ])
        ->assertStatus(422)
        ->assertJsonPath('message', 'no SSO');
});

it('falls back to the first enabled connection on a resolved tenant when no email is submitted', function () {
    config()->set('gatekeep.subdomain.base_domain', 'app.test');
    samlConnection([
        'tenant_key' => 'acme',
        'name' => 'Acme Disabled',
        'enabled' => false,
        'domains' => ['disabled.com'],
    ]);
    $enabled = samlConnection([
        'tenant_key' => 'acme',
        'name' => 'Acme Enabled',
        'enabled' => true,
        'domains' => ['acme.com'],
    ]);

    $this->post('http://acme.app.test/sso/discover', [
        'return_to' => '/account',
    ])
        ->assertRedirect(route('gatekeep.login', [
            'connection' => $enabled,
            'return_to' => '/account',
        ]));
});

it('selects the matching domain connection when a resolved tenant has multiple enabled connections', function () {
    config()->set('gatekeep.subdomain.base_domain', 'app.test');
    samlConnection([
        'tenant_key' => 'acme',
        'name' => 'Acme Primary',
        'enabled' => true,
        'domains' => ['acme.com'],
    ]);
    $subsidiary = samlConnection([
        'tenant_key' => 'acme',
        'name' => 'Acme Subsidiary',
        'enabled' => true,
        'domains' => ['subsidiary.com'],
    ]);

    $this->post('http://acme.app.test/sso/discover', [
        'email' => 'bob@subsidiary.com',
    ])
        ->assertRedirect(route('gatekeep.login', $subsidiary));
});

it('drops an unsafe return path during discovery', function () {
    $connection = samlConnection();

    $this->post('/sso/discover', [
        'email' => 'alice@acme.com',
        'return_to' => 'https://evil.example/phish',
    ])->assertRedirect(route('gatekeep.login', $connection));
});

it('rate limits discovery', function () {
    config()->set('gatekeep.rate_limits.discover_per_minute', 1);
    samlConnection();

    $this->post('/sso/discover', ['email' => 'alice@acme.com'])->assertRedirect();
    $this->post('/sso/discover', ['email' => 'alice@acme.com'])->assertStatus(429);
});
