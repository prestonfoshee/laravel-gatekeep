<?php

declare(strict_types=1);

use Gatekeep\Models\LoginAttempt;
use Illuminate\Support\Facades\DB;

it('shows login attempts for the current tenant only without hydrating connection configs', function () {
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

    DB::enableQueryLog();

    $this->getJson(route('gatekeep.admin.api.login-attempts.index'))
        ->assertOk()
        ->assertJsonPath('tenant', 'acme')
        ->assertJsonCount(1, 'attempts')
        ->assertJsonPath('attempts.0.connection', 'Acme Okta')
        ->assertJsonPath('attempts.0.status', 'failed')
        ->assertJsonPath('attempts.0.error_code', 'invalid_signature')
        ->assertJsonPath('attempts.0.ip', '203.0.113.10')
        ->assertDontSee('other_tenant')
        ->assertDontSee('unknown_connection');

    $connectionQueries = array_filter(
        DB::getQueryLog(),
        fn (array $entry): bool => str_contains((string) ($entry['query'] ?? ''), 'sso_connections'),
    );

    expect($connectionQueries)->not->toBeEmpty();

    foreach ($connectionQueries as $entry) {
        $sql = strtolower((string) ($entry['query'] ?? ''));
        expect($sql)->not->toContain('select *')
            ->and($sql)->not->toContain('config');
    }
});

it('renders an empty login attempt log', function () {
    actAsAdmin();

    $this->getJson(route('gatekeep.admin.api.login-attempts.index'))
        ->assertOk()
        ->assertJsonPath('tenant', 'acme')
        ->assertJsonCount(0, 'attempts');
});
