<?php

declare(strict_types=1);

use Gatekeep\Models\LoginAttempt;
use Inertia\Testing\AssertableInertia as Assert;

it('shows login attempts for the current tenant only', function () {
    actAsAdmin();
    $acme = samlConnection(['name' => 'Acme Okta', 'tenant_key' => 'acme', 'domains' => ['acme.com']]);
    $globex = samlConnection(['name' => 'Globex Okta', 'tenant_key' => 'globex', 'domains' => ['globex.com']]);

    LoginAttempt::query()->create([
        'sso_connection_id' => $acme->id,
        'status' => 'failed',
        'error_code' => 'invalid_signature',
        'ip' => '203.0.113.10',
    ]);
    LoginAttempt::query()->create([
        'sso_connection_id' => $globex->id,
        'status' => 'failed',
        'error_code' => 'other_tenant',
        'ip' => '203.0.113.11',
    ]);
    LoginAttempt::query()->create([
        'sso_connection_id' => null,
        'status' => 'failed',
        'error_code' => 'unknown_connection',
        'ip' => '203.0.113.12',
    ]);

    $this->get(route('gatekeep.admin.login-attempts.index'))
        ->assertOk()
        ->assertInertia(fn (Assert $page) => $page
            ->component('LoginAttempts/Index')
            ->where('tenant', 'acme')
            ->has('attempts', 1)
            ->where('attempts.0.connection', 'Acme Okta')
            ->where('attempts.0.status', 'failed')
            ->where('attempts.0.error_code', 'invalid_signature')
            ->where('attempts.0.ip', '203.0.113.10'))
        ->assertDontSee('other_tenant')
        ->assertDontSee('unknown_connection');
});

it('renders an empty login attempt log', function () {
    actAsAdmin();

    $this->get(route('gatekeep.admin.login-attempts.index'))
        ->assertOk()
        ->assertInertia(fn (Assert $page) => $page
            ->component('LoginAttempts/Index')
            ->where('tenant', 'acme')
            ->has('attempts', 0));
});
