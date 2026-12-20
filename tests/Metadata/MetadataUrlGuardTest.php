<?php

declare(strict_types=1);

use Gatekeep\Exceptions\MetadataImportException;
use Gatekeep\Metadata\MetadataUrlGuard;
use Gatekeep\Tests\Support\StaticHostResolver;

it('rejects metadata urls that are empty, zoned, or malformed', function (string $url) {
    $guard = new MetadataUrlGuard(new StaticHostResolver([]));

    expect(fn () => $guard->host($url))->toThrow(MetadataImportException::class);
})->with([
    'empty' => '',
    'unparsed' => 'https://',
    'zone id' => 'https://[fe80::1%eth0]/metadata',
    'bad shape' => 'https://-bad.example/metadata',
]);

it('reads an explicit metadata port', function () {
    $guard = new MetadataUrlGuard(new StaticHostResolver([]));

    expect($guard->port('https://idp.example:8443/metadata'))->toBe(8443);
});

it('rejects a resolved address that is not an ip', function () {
    $guard = new MetadataUrlGuard(new StaticHostResolver([
        'idp.example' => ['not-an-ip'],
    ]));

    expect(fn () => $guard->addresses('https://idp.example/metadata'))
        ->toThrow(MetadataImportException::class);
});

it('delegates expanded non-public cidrs, curl resolve pinning, redirects, and private-host allowlist', function () {
    $guard = new MetadataUrlGuard(new StaticHostResolver([
        'cgnat.example.test' => ['100.100.100.200'],
        'nat64.example.test' => ['64:ff9b::169.254.169.254'],
        'keycloak.test' => ['127.0.0.1'],
    ]));

    expect(fn () => $guard->curlResolve('https://cgnat.example.test/metadata'))
        ->toThrow(MetadataImportException::class, 'The metadata URL is not allowed.');
    expect(fn () => $guard->assertFetchable('https://nat64.example.test/metadata'))
        ->toThrow(MetadataImportException::class, 'The metadata URL is not allowed.');
    expect(fn () => $guard->resolveRedirect('https://keycloak.test/a', ''))
        ->toThrow(MetadataImportException::class, 'The metadata URL is not allowed.');

    config()->set('gatekeep.outbound.allowed_private_hosts', ['keycloak.test']);

    expect($guard->curlResolve('https://keycloak.test:8443/metadata'))
        ->toBe(['keycloak.test:8443:127.0.0.1'])
        ->and($guard->resolveRedirect('https://keycloak.test:8443/a/b', '/c'))
        ->toBe('https://keycloak.test:8443/c');
});
