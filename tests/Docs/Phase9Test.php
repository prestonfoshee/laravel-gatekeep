<?php

declare(strict_types=1);

it('publishes the package version from the git tag and keeps path installs on dev-main', function () {
    $root = dirname(__DIR__, 2);
    /** @var array<string, mixed> $composer */
    $composer = json_decode((string) file_get_contents($root.'/composer.json'), true);
    /** @var array<string, mixed> $demo */
    $demo = json_decode((string) file_get_contents($root.'/demo/composer.json'), true);

    expect($composer)->not->toHaveKey('version')
        ->and(is_dir($root.'/packages/admin'))->toBeFalse()
        ->and(is_file($root.'/src/Admin/Http/Controllers/SpaController.php'))->toBeTrue()
        ->and($composer['require']['web-token/jwt-library'] ?? null)->toBe('^4.3')
        ->and(isset($composer['require']['inertiajs/inertia-laravel']))->toBeFalse()
        ->and($composer['require'] ?? [])->not->toHaveKey('stancl/tenancy')
        ->and($composer['require-dev'] ?? [])->not->toHaveKey('prestonfoshee/laravel-gatekeep-admin')
        ->and($composer['scripts']['test:coverage'] ?? null)->toContain('--min=90')
        ->and($composer['scripts']['test:mutate'] ?? null)->toContain('--mutate')
        ->and($composer['scripts']['test:mutate'] ?? null)->toContain('--min=65')
        ->and($composer['scripts']['test:mutate'] ?? null)->toContain('ConnectionConfigValidator')
        ->and($composer['scripts']['test:mutate'] ?? null)->toContain('IdTokenValidator');

    $pinned = [];

    foreach ($demo['repositories'] ?? [] as $repository) {
        if (! is_array($repository)) {
            continue;
        }

        $versions = $repository['options']['versions'] ?? null;

        if (is_array($versions)) {
            $pinned = array_merge($pinned, $versions);
        }
    }

    expect($pinned['prestonfoshee/laravel-gatekeep'] ?? null)->toBe('dev-main')
        ->and($pinned)->not->toHaveKey('prestonfoshee/laravel-gatekeep-admin')
        ->and($demo['require'] ?? [])->not->toHaveKey('prestonfoshee/laravel-gatekeep-admin');
});

it('maps each section 8 control to a test file that exists', function () {
    $root = dirname(__DIR__, 2);
    $checklist = (string) file_get_contents($root.'/docs/security-checklist.md');

    $paths = [
        'tests/Saml/SpInitiatedLoginTest.php',
        'tests/Saml/MultiCertificateLoginTest.php',
        'tests/Saml/IdpInitiatedLoginTest.php',
        'tests/Saml/ReplayGuardTest.php',
        'tests/Saml/SafeRedirectTest.php',
        'tests/Saml/DiscoveryTest.php',
        'tests/Saml/RoutesTest.php',
        'tests/Oidc/OidcLoginTest.php',
        'tests/Http/SsoComponentsTest.php',
        'tests/Models/SsoConnectionTest.php',
        'tests/Models/SpCertificateTest.php',
        'tests/Provisioning/LoginFlowTest.php',
        'tests/Provisioning/DefaultUserProvisionerTest.php',
        'tests/Metadata/MetadataImporterTest.php',
        'tests/Validation/ConnectionConfigValidatorTest.php',
        'docs/guide/install.md',
        'docs/guide/quick-start.md',
        'docs/guide/okta.md',
        'docs/guide/entra.md',
        'docs/guide/keycloak.md',
        'docs/guide/extending.md',
        'docs/guide/security.md',
        'docs/guide/upgrade.md',
        'docs/.vitepress/config.mts',
        '.github/workflows/coverage.yml',
        '.github/workflows/mutation.yml',
        '.github/workflows/docs.yml',
        '.github/workflows/release.yml',
    ];

    foreach ($paths as $path) {
        expect($checklist)->toContain('ConnectionConfigValidator')
            ->and(is_file($root.'/'.$path))->toBeTrue();
    }

    foreach ([
        'tests/Saml/SpInitiatedLoginTest.php',
        'tests/Saml/IdpInitiatedLoginTest.php',
        'tests/Oidc/OidcLoginTest.php',
        'tests/Metadata/MetadataImporterTest.php',
        'tests/Provisioning/DefaultUserProvisionerTest.php',
        'tests/Validation/ConnectionConfigValidatorTest.php',
    ] as $path) {
        expect($checklist)->toContain($path);
    }
});
