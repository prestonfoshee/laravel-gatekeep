<?php

declare(strict_types=1);

use Gatekeep\Http\Middleware\RedirectIfSsoRequired;
use Illuminate\Support\Facades\Route;

beforeEach(function () {
    Route::post('/login', fn () => response('password-ok'))->middleware('gatekeep.sso-required');
    Route::get('/login', fn () => response('password-form'))->middleware('gatekeep.sso-required');
});

it('registers the sso middleware alias', function () {
    expect(app('router')->getMiddleware()['gatekeep.sso-required'] ?? null)
        ->toBe(RedirectIfSsoRequired::class);
});

it('redirects password login for an enforced domain to sso', function () {
    $connection = ssoConnection([
        'provisioning' => ['enforce_sso' => true],
    ]);

    $response = $this->post('/login', [
        'email' => 'Alice@ACME.com',
        'password' => 'secret-password',
        'return_to' => '/dashboard',
    ]);

    $response->assertRedirect(route('gatekeep.login', [
        'connection' => $connection,
        'return_to' => '/dashboard',
    ]));

    expect((string) $response->headers->get('Location'))->not->toContain('secret-password');
});

it('lets password login continue when the domain is not enforced', function () {
    ssoConnection();

    $this->post('/login', [
        'email' => 'alice@acme.com',
        'password' => 'secret-password',
    ])->assertOk()->assertSee('password-ok');
});

it('lets password login continue when enforce_sso is not boolean true', function () {
    ssoConnection([
        'provisioning' => ['enforce_sso' => 'yes'],
    ]);

    $this->post('/login', [
        'email' => 'alice@acme.com',
        'password' => 'secret-password',
    ])->assertOk();
});

it('uses the global enforce flag when the connection omits the key', function () {
    config()->set('gatekeep.enforce_sso', true);
    $connection = ssoConnection();

    $this->post('/login', [
        'email' => 'alice@acme.com',
        'password' => 'secret-password',
    ])->assertRedirect(route('gatekeep.login', $connection));
});

it('lets a connection turn enforcement off while the global flag is on', function () {
    config()->set('gatekeep.enforce_sso', true);
    ssoConnection([
        'provisioning' => ['enforce_sso' => false],
    ]);

    $this->post('/login', [
        'email' => 'alice@acme.com',
        'password' => 'secret-password',
    ])->assertOk()->assertSee('password-ok');
});

it('lets password login continue for an unknown or disabled domain', function (array $overrides) {
    ssoConnection($overrides);

    $this->post('/login', [
        'email' => 'alice@acme.com',
        'password' => 'secret-password',
    ])->assertOk()->assertSee('password-ok');
})->with([
    'disabled connection' => [['enabled' => false, 'provisioning' => ['enforce_sso' => true]]],
    'other domain' => [['domains' => ['other.test'], 'provisioning' => ['enforce_sso' => true]]],
]);

it('lets password login continue when the email has no domain', function () {
    ssoConnection([
        'provisioning' => ['enforce_sso' => true],
    ]);

    $this->post('/login', [
        'email' => 'not-an-email',
        'password' => 'secret-password',
    ])->assertOk()->assertSee('password-ok');
});

it('does not redirect a password form that has no email yet', function () {
    ssoConnection([
        'provisioning' => ['enforce_sso' => true],
    ]);

    $this->get('/login')->assertOk()->assertSee('password-form');
    $this->post('/login', [
        'password' => 'secret-password',
    ])->assertOk()->assertSee('password-ok');
});

it('drops an unsafe return path when redirecting to sso', function () {
    $connection = ssoConnection([
        'provisioning' => ['enforce_sso' => true],
    ]);

    $this->post('/login', [
        'email' => 'alice@acme.com',
        'password' => 'secret-password',
        'return_to' => 'https://evil.example/phish',
    ])->assertRedirect(route('gatekeep.login', $connection));
});
