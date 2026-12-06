<?php

declare(strict_types=1);

use Gatekeep\Exceptions\SsoException;
use Gatekeep\Saml\SamlSettingsFactory;
use Gatekeep\Tests\Support\SamlResponseFactory;

it('uses a connection entity id and falls back to the configured one', function () {
    $factory = app(SamlSettingsFactory::class);
    $overridden = samlConnection();
    $overridden->config = array_replace($overridden->config, [
        'sp_entity_id' => 'https://override.example/sp',
    ]);

    expect($factory->forConnection($overridden)['sp']['entityId'])->toBe('https://override.example/sp');

    config()->set('gatekeep.saml.sp_entity_id', 'https://configured.example/sp');
    config()->set('gatekeep.saml.signature_algorithm', '');
    $configured = samlConnection([
        'domains' => ['configured.example'],
    ]);
    $configured->config = array_replace($configured->config, [
        'sp_entity_id' => '',
    ]);
    $settings = $factory->forConnection($configured);

    expect($settings['sp']['entityId'])->toBe('https://configured.example/sp')
        ->and($settings['security']['signatureAlgorithm'])->toBe('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256');
});

it('rejects a saml connection that is missing required settings', function (array $config) {
    $connection = samlConnection();
    $connection->config = $config;

    expect(fn () => app(SamlSettingsFactory::class)->forConnection($connection))
        ->toThrow(SsoException::class);
})->with([
    'url' => [[
        'idp_entity_id' => 'https://idp.example/entity',
        'sso_url' => 'not-a-url',
        'x509_certs' => [SamlResponseFactory::certificate()],
    ]],
    'certificates' => [[
        'idp_entity_id' => 'https://idp.example/entity',
        'sso_url' => 'https://idp.example/sso',
        'x509_certs' => 'cert',
    ]],
    'blank certificate' => [[
        'idp_entity_id' => 'https://idp.example/entity',
        'sso_url' => 'https://idp.example/sso',
        'x509_certs' => ['   '],
    ]],
    'entity id' => [[
        'sso_url' => 'https://idp.example/sso',
        'x509_certs' => [SamlResponseFactory::certificate()],
    ]],
]);
