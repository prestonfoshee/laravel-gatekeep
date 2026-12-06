<?php

declare(strict_types=1);

use App\Support\DemoTenants;

require_once dirname(__DIR__, 2).'/demo/app/Support/DemoTenants.php';

it('aligns the keycloak realm with the seeded tenants', function () {
    $root = dirname(__DIR__, 2);
    $decoded = json_decode((string) file_get_contents($root.'/demo/keycloak/realm.json'), true);

    expect($decoded)->toBeArray()
        ->and($decoded['realm'] ?? null)->toBe('gatekeep');

    $clients = [];

    foreach ($decoded['clients'] as $client) {
        expect($client)->toBeArray();
        $clients[$client['clientId']] = $client;
    }

    $saml = $clients[DemoTenants::acmeEntityId()];
    $oidc = $clients[DemoTenants::OIDC_CLIENT_ID];

    expect($saml['protocol'])->toBe('saml')
        ->and($saml['redirectUris'])->toContain(DemoTenants::acmeAcs())
        ->and($saml['attributes']['saml_assertion_consumer_url_post'] ?? null)->toBe(DemoTenants::acmeAcs())
        ->and($oidc['protocol'])->toBe('openid-connect')
        ->and($oidc['secret'])->toBe(DemoTenants::OIDC_CLIENT_SECRET)
        ->and($oidc['redirectUris'])->toContain(DemoTenants::globexCallback());

    $users = [];

    foreach ($decoded['users'] as $user) {
        $users[$user['username']] = $user['email'];
    }

    expect($users)->toMatchArray([
        'ada' => 'ada@acme.test',
        'grace' => 'grace@globex.test',
    ]);

    $compose = (string) file_get_contents($root.'/docker-compose.yml');

    expect($compose)->toContain('image: postgres:16-alpine')
        ->and($compose)->toContain('quay.io/keycloak/keycloak:26.4')
        ->and($compose)->toContain('demo/keycloak/realm.json')
        ->and($compose)->toContain('dockerfile: demo/Dockerfile');
});
