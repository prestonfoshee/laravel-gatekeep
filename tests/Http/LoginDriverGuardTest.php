<?php

declare(strict_types=1);

use Gatekeep\DriverManager;
use Gatekeep\Facades\Gatekeep;
use Illuminate\Support\Manager;

it('rejects login when the protocol driver is not registered', function () {
    $connection = samlConnection();
    $manager = app(DriverManager::class);
    $creators = (new ReflectionClass(Manager::class))->getProperty('customCreators');
    $registered = $creators->getValue($manager);
    unset($registered['saml']);
    $creators->setValue($manager, $registered);

    $this->get('/sso/'.$connection->id.'/login')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');
});

it('rejects login when the protocol driver is not a driver', function () {
    $connection = samlConnection();
    Gatekeep::extend('saml', fn (): stdClass => new stdClass);

    $this->get('/sso/'.$connection->id.'/login')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');
});
