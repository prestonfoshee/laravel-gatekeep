<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\URL;

beforeEach(function () {
    config()->set('app.url', 'http://localhost');
    URL::forceRootUrl('http://localhost');
});

it('links the sso button at the connection login without javascript', function () {
    $connection = samlConnection();

    $html = Blade::render('<x-gatekeep::sso-button :connection="$connection" return-to="/account" />', [
        'connection' => $connection,
    ]);

    expect($html)->not->toContain('<script')
        ->and($html)->toContain('return_to=%2Faccount')
        ->and($html)->toContain((string) $connection->getKey());

    preg_match('/href="([^"]+)"/', $html, $matches);
    $href = html_entity_decode($matches[1] ?? '', ENT_QUOTES);
    $parts = parse_url($href);
    $path = (is_array($parts) ? ($parts['path'] ?? '/') : '/').(is_array($parts) && isset($parts['query']) ? '?'.$parts['query'] : '');

    $this->get($path)->assertStatus(302);
});

it('drops an unsafe return path from the sso button', function () {
    $connection = ssoConnection();

    $html = Blade::render('<x-gatekeep::sso-button :connection="$connection" return-to="https://evil.example/phish" />', [
        'connection' => $connection,
    ]);

    expect($html)->not->toContain('evil.example')
        ->and($html)->not->toContain('return_to');
});

it('escapes the sso button label', function () {
    $connection = ssoConnection();

    $html = Blade::render('<x-gatekeep::sso-button :connection="$connection" :label="$label" />', [
        'connection' => $connection,
        'label' => '<script>alert(1)</script>',
    ]);

    expect($html)->not->toContain('<script>alert')
        ->and($html)->toContain('&lt;script&gt;');
});

it('renders a submit button when the sso button has no connection', function () {
    $html = Blade::render('<x-gatekeep::sso-button label="Sign in" />');

    expect($html)->toContain('<button')
        ->and($html)->toContain('type="submit"')
        ->and($html)->toContain('Sign in')
        ->and($html)->not->toContain('<a');
});

it('renders a javascript-free discovery form that posts to discover', function () {
    $connection = samlConnection();

    $html = Blade::render('<x-gatekeep::discovery-form return-to="/account" />');

    expect($html)->not->toContain('<script')
        ->and($html)->not->toContain('javascript:')
        ->and($html)->toContain('method="POST"')
        ->and($html)->toContain(route('gatekeep.discover'))
        ->and($html)->toContain('name="email"')
        ->and($html)->toContain('name="_token"')
        ->and($html)->toContain('name="return_to"')
        ->and($html)->toContain('value="/account"')
        ->and($html)->toContain('type="submit"');

    $this->post('/sso/discover', [
        'email' => 'alice@acme.com',
        'return_to' => '/account',
    ])->assertRedirect(route('gatekeep.login', [
        'connection' => $connection,
        'return_to' => '/account',
    ]));
});

it('omits an unsafe return path from the discovery form', function () {
    $html = Blade::render('<x-gatekeep::discovery-form return-to="https://evil.example/phish" />');

    expect($html)->not->toContain('evil.example')
        ->and($html)->not->toContain('name="return_to"');
});
