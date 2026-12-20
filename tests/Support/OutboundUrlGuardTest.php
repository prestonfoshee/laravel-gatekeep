<?php

declare(strict_types=1);

use Gatekeep\Exceptions\SsoException;
use Gatekeep\Support\OutboundUrlGuard;
use Gatekeep\Tests\Support\StaticHostResolver;

it('rejects malformed, non-https, credentialed, fragmented, zoned, and local urls', function (string $url) {
    $guard = new OutboundUrlGuard(new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1'],
    ]));

    expect(fn () => $guard->assertAllowed($url))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');
})->with([
    'empty' => '',
    'whitespace' => 'https://idp.example.test/a b',
    'trailing crlf' => "https://idp.example.test/metadata\r\n",
    'null byte' => "https://idp.example.test/metadata\0",
    'control char' => "https://idp.example.test/meta\x1fdata",
    'backslash' => 'https://idp.example.test/a\\b',
    'unparsed' => 'https://',
    'plain http' => 'http://idp.example.test/metadata',
    'ftp scheme' => 'ftp://idp.example.test/metadata',
    'userinfo' => 'https://user:pass@idp.example.test/metadata',
    'username only' => 'https://user@idp.example.test/metadata',
    'fragment' => 'https://idp.example.test/metadata#section',
    'zero port' => 'https://idp.example.test:0/metadata',
    'ipv6 zone id' => 'https://[fe80::1%eth0]/metadata',
    'bad host shape' => 'https://-bad.example.test/metadata',
    'decimal loopback' => 'https://2130706433/latest',
    'short ip' => 'https://127.1/metadata',
    'numeric host' => 'https://123/metadata',
    'localhost' => 'https://localhost/metadata',
    'localhost.localdomain' => 'https://localhost.localdomain/metadata',
    'metadata.google.internal' => 'https://metadata.google.internal/computeMetadata/v1/',
]);

it('rejects all non-public ipv4 and ipv6 ranges as literals and dns results', function (string $address) {
    $guard = new OutboundUrlGuard(new StaticHostResolver([
        'resolved.example.test' => [$address],
    ]));

    $literalHost = str_contains($address, ':') ? '['.$address.']' : $address;

    expect(fn () => $guard->assertAllowed('https://'.$literalHost.'/resource'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');

    expect(fn () => $guard->assertAllowed('https://resolved.example.test/resource'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');
})->with([
    'ipv4 unspecified' => '0.0.0.0',
    'ipv4 this network' => '0.1.2.3',
    'ipv4 private 10/8' => '10.0.0.1',
    'ipv4 cgnat start' => '100.64.0.1',
    'ipv4 cgnat cloud metadata' => '100.100.100.200',
    'ipv4 cgnat end' => '100.127.255.254',
    'ipv4 loopback' => '127.0.0.1',
    'ipv4 link-local metadata' => '169.254.169.254',
    'ipv4 private 172.16/12' => '172.16.0.1',
    'ipv4 private 172.31/12' => '172.31.255.254',
    'ipv4 ietf protocol assignments' => '192.0.0.1',
    'ipv4 private 192.168/16' => '192.168.1.1',
    'ipv4 benchmark 198.18/15' => '198.18.0.1',
    'ipv4 benchmark 198.19/15' => '198.19.255.254',
    'ipv4 multicast start' => '224.0.0.1',
    'ipv4 multicast end' => '239.255.255.255',
    'ipv4 reserved start' => '240.0.0.1',
    'ipv4 broadcast' => '255.255.255.255',
    'ipv6 unspecified' => '::',
    'ipv6 loopback' => '::1',
    'ipv6 deprecated ipv4-compatible' => '::127.0.0.1',
    'ipv6 ipv4-mapped loopback' => '::ffff:127.0.0.1',
    'ipv6 ipv4-mapped metadata' => '::ffff:169.254.169.254',
    'ipv6 ipv4-mapped cgnat' => '::ffff:100.100.100.200',
    'ipv6 nat64 metadata' => '64:ff9b::169.254.169.254',
    'ipv6 nat64 public' => '64:ff9b::1.1.1.1',
    'ipv6 ipv4-translated loopback' => '::ffff:0:127.0.0.1',
    'ipv6 ipv4-translated public' => '::ffff:0:8.8.8.8',
    'ipv6 unique-local fc00' => 'fc00::1',
    'ipv6 unique-local fd00' => 'fd00::1',
    'ipv6 link-local' => 'fe80::1',
    'ipv6 deprecated site-local' => 'fec0::1',
    'ipv6 multicast' => 'ff02::1',
]);

it('allows public ipv4 and ipv6 addresses including boundary values', function (string $address) {
    $guard = new OutboundUrlGuard(new StaticHostResolver([
        'public.example.test' => [$address],
    ]));

    $literalHost = str_contains($address, ':') ? '['.$address.']' : $address;

    expect($guard->addresses('https://'.$literalHost.'/resource'))->toBe([$address])
        ->and($guard->addresses('https://public.example.test/resource'))->toBe([$address]);
})->with([
    'cloudflare dns' => '1.1.1.1',
    'google dns' => '8.8.8.8',
    'just below cgnat' => '100.63.255.255',
    'just above cgnat' => '100.128.0.1',
    'just above 172.16/12' => '172.32.0.1',
    'just above 192.0.0/24' => '192.0.1.1',
    'just above benchmark' => '198.20.0.1',
    'just below multicast' => '223.255.255.255',
    'public ipv6' => '2001:4860:4860::8888',
    'ipv4-mapped public ipv4' => '::ffff:8.8.8.8',
]);

it('rejects unresolved hosts, mixed public-and-private dns results, and invalid dns records', function (array $addresses) {
    $guard = new OutboundUrlGuard(new StaticHostResolver([
        'idp.example.test' => $addresses,
    ]));

    expect(fn () => $guard->addresses('https://idp.example.test/resource'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');
})->with([
    'unresolved' => [[]],
    'mixed private' => [['1.1.1.1', '100.100.100.200']],
    'invalid ip' => [['not-an-ip']],
]);

it('builds pinned curl resolve entries for hostnames and empty entries for ip literals', function () {
    $guard = new OutboundUrlGuard(new StaticHostResolver([
        'idp.example.test' => ['1.1.1.1', '2001:4860:4860::8888'],
    ]));

    expect($guard->curlResolve('https://IDP.EXAMPLE.TEST/resource'))->toBe([
        'idp.example.test:443:1.1.1.1',
        'idp.example.test:443:[2001:4860:4860::8888]',
    ])->and($guard->curlResolve('https://idp.example.test:8443/resource'))->toBe([
        'idp.example.test:8443:1.1.1.1',
        'idp.example.test:8443:[2001:4860:4860::8888]',
    ])->and($guard->curlResolve('https://8.8.8.8/resource'))->toBe([]);
});

it('permits private-ip hosts explicitly allowlisted in gatekeep.outbound.allowed_private_hosts', function () {
    config()->set('gatekeep.outbound.allowed_private_hosts', [' KEYCLOAK.TEST ', 123, '']);

    $guard = new OutboundUrlGuard(new StaticHostResolver([
        'keycloak.test' => ['127.0.0.1', 'fd00::1'],
        'sub.keycloak.test' => ['127.0.0.1'],
        'other.internal' => ['10.0.0.5'],
        'unresolved.test' => [],
    ]));

    expect($guard->curlResolve('https://keycloak.test:8443/realms/demo'))->toBe([
        'keycloak.test:8443:127.0.0.1',
        'keycloak.test:8443:[fd00::1]',
    ]);

    expect(fn () => $guard->assertAllowed('http://keycloak.test:8443/realms/demo'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');

    expect(fn () => $guard->assertAllowed('https://sub.keycloak.test/realms/demo'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');

    expect(fn () => $guard->assertAllowed('https://other.internal/realms/demo'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');

    config()->set('gatekeep.outbound.allowed_private_hosts', ['unresolved.test', 'metadata.google.internal']);

    expect(fn () => $guard->assertAllowed('https://unresolved.test/realms/demo'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');

    expect(fn () => $guard->assertAllowed('https://metadata.google.internal/computeMetadata/v1/'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');
});

it('handles non-array allowed_private_hosts config safely', function () {
    config()->set('gatekeep.outbound.allowed_private_hosts', 'keycloak.test');

    $guard = new OutboundUrlGuard(new StaticHostResolver([
        'keycloak.test' => ['127.0.0.1'],
    ]));

    expect(fn () => $guard->assertAllowed('https://keycloak.test/realms/demo'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');
});

it('resolves absolute, protocol-relative, root-relative, and path-relative redirects', function () {
    $guard = new OutboundUrlGuard(new StaticHostResolver([]));

    expect($guard->resolveRedirect('https://idp.example.test:8443/a/b', 'https://cdn.example.test/c'))
        ->toBe('https://cdn.example.test/c')
        ->and($guard->resolveRedirect('https://idp.example.test:8443/a/b', 'http://cdn.example.test/c'))
        ->toBe('http://cdn.example.test/c')
        ->and($guard->resolveRedirect('https://idp.example.test:8443/a/b', '//cdn.example.test/c'))
        ->toBe('https://cdn.example.test/c')
        ->and($guard->resolveRedirect('https://idp.example.test:8443/a/b', '/c'))
        ->toBe('https://idp.example.test:8443/c')
        ->and($guard->resolveRedirect('https://idp.example.test:8443/a/b', 'c.xml'))
        ->toBe('https://idp.example.test:8443/a/c.xml')
        ->and($guard->resolveRedirect('https://idp.example.test/a/b', 'ftp://evil.example.test/x'))
        ->toBe('ftp://evil.example.test/x');

    expect(fn () => $guard->resolveRedirect('https://idp.example.test/a', ''))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');
    expect(fn () => $guard->resolveRedirect('https://idp.example.test/a', 'https://idp.example.test/a\\b'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');
});

it('enforces ip-literal policy directly inside host() and checks normalized origins', function () {
    $guard = new OutboundUrlGuard(new StaticHostResolver([]));

    expect($guard->host('https://8.8.8.8/resource'))->toBe('8.8.8.8')
        ->and($guard->isSameOrigin('https://IDP.EXAMPLE.TEST/userinfo', 'https://idp.example.test:443/v2/userinfo'))->toBeTrue()
        ->and($guard->isSameOrigin('https://idp.example.test:8443/a', 'https://idp.example.test:8443/b'))->toBeTrue()
        ->and($guard->isSameOrigin('https://idp.example.test/a', 'https://other.example.test/a'))->toBeFalse()
        ->and($guard->isSameOrigin('https://idp.example.test/a', 'https://idp.example.test:8443/a'))->toBeFalse();

    expect(fn () => $guard->host('https://127.0.0.1/resource'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');
    expect(fn () => $guard->host('https://[::1]/resource'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');
    expect(fn () => $guard->isSameOrigin('https://idp.example.test/a', 'http://idp.example.test/a'))
        ->toThrow(SsoException::class, 'The outbound URL is not allowed.');

    config()->set('gatekeep.outbound.allowed_private_hosts', ['[::1]', 'KEYCLOAK.TEST']);

    expect($guard->host('https://[::1]/resource'))->toBe('::1')
        ->and($guard->isAllowedPrivateHost('keycloak.test'))->toBeTrue()
        ->and($guard->isAllowedPrivateHost('[::1]'))->toBeTrue()
        ->and($guard->isAllowedPrivateHost('other.test'))->toBeFalse();
});
