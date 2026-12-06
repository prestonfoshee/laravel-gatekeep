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
