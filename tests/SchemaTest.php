<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

it('creates the gatekeep tables', function () {
    expect(Schema::getColumnListing('sso_connections'))->toBe([
        'id',
        'tenant_key',
        'name',
        'protocol',
        'enabled',
        'domains',
        'config',
        'attribute_map',
        'provisioning',
        'metadata_url',
        'metadata_refreshed_at',
        'created_at',
        'updated_at',
    ])->and(Schema::getColumnListing('sso_connection_domains'))->toBe([
        'domain',
        'sso_connection_id',
    ])->and(Schema::hasColumn('sso_connection_domains', 'verified_at'))->toBeFalse()
        ->and(Schema::getColumnListing('sso_identities'))->toBe([
            'id',
            'sso_connection_id',
            'subject',
            'user_type',
            'user_id',
            'last_login_at',
        ])->and(Schema::getColumnListing('sso_replay_cache'))->toBe([
            'key',
            'expires_at',
        ])->and(Schema::getColumnListing('sso_sp_certificates'))->toBe([
            'id',
            'sso_connection_id',
            'certificate',
            'private_key',
            'status',
            'not_after',
            'created_at',
            'updated_at',
        ])->and(Schema::getColumnListing('sso_login_attempts'))->toBe([
            'id',
            'sso_connection_id',
            'status',
            'error_code',
            'ip',
            'created_at',
            'updated_at',
        ]);
});

it('sizes sso_connections columns for large encrypted configs and long metadata urls', function () {
    $columns = collect(Schema::getColumns('sso_connections'))->keyBy('name');
    $largePayload = str_repeat('a', 70_000);
    $longMetadataUrl = 'https://idp.acme.test/federation/metadata?token='.str_repeat('b', 300);

    $connection = ssoConnection([
        'config' => [
            'idp_entity_id' => 'https://idp.acme.test',
            'x509_certs' => [$largePayload],
        ],
        'metadata_url' => $longMetadataUrl,
    ]);

    $rawConfig = DB::table('sso_connections')->where('id', $connection->id)->value('config');

    expect(strtolower((string) $columns->get('config')['type_name']))->toBeIn(['text', 'longtext'])
        ->and(strtolower((string) $columns->get('metadata_url')['type_name']))->toBe('text')
        ->and(is_string($rawConfig) ? strlen($rawConfig) : 0)->toBeGreaterThan(65_535)
        ->and(strlen($longMetadataUrl))->toBeGreaterThan(255)
        ->and($connection->fresh()->config['x509_certs'][0])->toBe($largePayload)
        ->and($connection->fresh()->metadata_url)->toBe($longMetadataUrl);
});

it('indexes sso_login_attempts for connection pagination and retention pruning', function () {
    $indexedColumns = collect(Schema::getIndexes('sso_login_attempts'))
        ->pluck('columns')
        ->all();

    expect($indexedColumns)->toContain(['sso_connection_id', 'id'])
        ->and($indexedColumns)->toContain(['created_at']);
});
