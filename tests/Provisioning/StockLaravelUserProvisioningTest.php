<?php

declare(strict_types=1);

use Gatekeep\Concerns\HasSsoIdentities;
use Gatekeep\Contracts\UserProvisioner;
use Gatekeep\DriverManager;
use Gatekeep\Enums\Protocol;
use Gatekeep\Events\SsoUserProvisioned;
use Gatekeep\Events\SsoUserUpdated;
use Gatekeep\Exceptions\ProvisioningDenied;
use Gatekeep\Facades\Gatekeep;
use Gatekeep\Gatekeep as GatekeepManager;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Models\SsoIdentity;
use Gatekeep\Provisioning\DefaultUserProvisioner;
use Gatekeep\Tests\Fixtures\User;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as AuthenticatableUser;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;

beforeEach(function () {
    config()->set('gatekeep.user_model', User::class);
    config()->set('gatekeep.provisioning.jit', true);
    config()->set('gatekeep.provisioning.update_on_login', true);
    config()->set('gatekeep.provisioning.provisioner', DefaultUserProvisioner::class);
    Gatekeep::resetHooks();
});

afterEach(function () {
    Model::shouldBeStrict(false);
    Gatekeep::resetHooks();
});

it('provisions and updates users against a strict stock laravel users table and model', function () {
    Event::fake([SsoUserProvisioned::class, SsoUserUpdated::class]);

    expect(Schema::hasColumns('users', ['id', 'name', 'email', 'email_verified_at', 'password', 'remember_token', 'created_at', 'updated_at']))->toBeTrue()
        ->and(Schema::hasColumn('users', 'first_name'))->toBeFalse()
        ->and(Schema::hasColumn('users', 'last_name'))->toBeFalse();

    $stockUserModel = new class extends AuthenticatableUser
    {
        use HasSsoIdentities;

        protected $table = 'users';

        /**
         * @var list<string>
         */
        protected $fillable = [
            'name',
            'email',
            'password',
        ];

        /**
         * @var list<string>
         */
        protected $hidden = [
            'password',
            'remember_token',
        ];

        /**
         * @return array<string, string>
         */
        protected function casts(): array
        {
            return [
                'email_verified_at' => 'datetime',
                'password' => 'hashed',
            ];
        }
    };

    Model::shouldBeStrict(true);
    config()->set('gatekeep.user_model', $stockUserModel::class);

    $connection = ssoConnection();
    $provisioner = app(UserProvisioner::class);

    $created = $provisioner->provision($connection, new SsoUser(
        id: 'stock-1',
        email: 'alice@acme.com',
        firstName: 'Alice',
        lastName: 'Adams',
        groups: [],
        raw: [],
    ));

    expect($created)->toBeInstanceOf($stockUserModel::class)
        ->and($created->name)->toBe('Alice Adams')
        ->and($created->email)->toBe('alice@acme.com')
        ->and($created->email_verified_at)->not->toBeNull()
        ->and(Hash::isHashed($created->password))->toBeTrue();

    // Unchanged name on second login does not emit SsoUserUpdated.
    $same = $provisioner->provision($connection, new SsoUser(
        id: 'stock-1',
        email: 'alice@acme.com',
        firstName: 'Alice',
        lastName: 'Adams',
        groups: [],
        raw: [],
    ));

    expect($same->is($created))->toBeTrue();
    Event::assertNotDispatched(SsoUserUpdated::class);

    // Changed name updates `name` cleanly without touching non-existent columns.
    $updated = $provisioner->provision($connection, new SsoUser(
        id: 'stock-1',
        email: 'alice@acme.com',
        firstName: 'Alicia',
        lastName: 'Adamson',
        groups: [],
        raw: [],
    ));

    expect($updated->is($created))->toBeTrue()
        ->and($updated->fresh()?->name)->toBe('Alicia Adamson');
    Event::assertDispatchedTimes(SsoUserUpdated::class, 1);
});

it('assembles display names and falls back to email local-part when names are missing', function (?string $firstName, ?string $lastName, string $email, string $expectedName) {
    $connection = ssoConnection();
    $account = app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'name-case-'.$email,
        email: $email,
        firstName: $firstName,
        lastName: $lastName,
        groups: [],
        raw: [],
    ));

    expect($account)->toBeInstanceOf(User::class)
        ->and($account->name)->toBe($expectedName)
        ->and(Hash::isHashed($account->password))->toBeTrue();
})->with([
    'both names' => ['Alice', 'Adams', 'both@acme.com', 'Alice Adams'],
    'first name only' => ['Alice', null, 'first@acme.com', 'Alice'],
    'last name only' => [null, 'Adams', 'last@acme.com', 'Adams'],
    'trimmed whitespace' => ['  Alice  ', '   ', 'trimmed@acme.com', 'Alice'],
    'fallback to email local-part' => [null, null, 'alice.adams@acme.com', 'alice.adams'],
    'empty names fallback to email local-part' => ['   ', '', 'fallback@acme.com', 'fallback'],
]);

it('sets email_verified_at for saml and verified oidc users but leaves it null for unverified oidc jit users', function () {
    $provisioner = app(UserProvisioner::class);
    $saml = ssoConnection([
        'tenant_key' => 'saml-tenant',
        'domains' => ['saml.test'],
        'protocol' => Protocol::Saml,
    ]);
    $oidc = oidcConnection([
        'tenant_key' => 'oidc-tenant',
        'domains' => ['oidc.test'],
    ]);

    $samlAccount = $provisioner->provision($saml, new SsoUser(
        id: 'saml-sub',
        email: 'alice@saml.test',
        firstName: 'Alice',
        lastName: 'Saml',
        groups: [],
        raw: [],
        emailVerified: null,
    ));

    $verifiedOidcAccount = $provisioner->provision($oidc, new SsoUser(
        id: 'oidc-verified',
        email: 'verified@oidc.test',
        firstName: 'Vera',
        lastName: 'Oidc',
        groups: [],
        raw: [],
        emailVerified: true,
    ));

    $unverifiedOidcAccount = $provisioner->provision($oidc, new SsoUser(
        id: 'oidc-unverified',
        email: 'unverified@oidc.test',
        firstName: 'Uma',
        lastName: 'Oidc',
        groups: [],
        raw: [],
        emailVerified: false,
    ));

    $omittedOidcAccount = $provisioner->provision($oidc, new SsoUser(
        id: 'oidc-omitted',
        email: 'omitted@oidc.test',
        firstName: 'Omar',
        lastName: 'Oidc',
        groups: [],
        raw: [],
        emailVerified: null,
    ));

    expect($samlAccount->email_verified_at)->not->toBeNull()
        ->and($verifiedOidcAccount->email_verified_at)->not->toBeNull()
        ->and($unverifiedOidcAccount->email_verified_at)->toBeNull()
        ->and($omittedOidcAccount->email_verified_at)->toBeNull();
});

it('supports custom first_name and last_name schemas via createUsersUsing and updateUsersUsing hooks', function () {
    Event::fake([SsoUserProvisioned::class, SsoUserUpdated::class]);

    Schema::create('custom_profile_users', function (Blueprint $table): void {
        $table->id();
        $table->string('email')->unique();
        $table->string('first_name')->nullable();
        $table->string('last_name')->nullable();
        $table->timestamps();
    });

    try {
        $customUserModel = new class extends AuthenticatableUser
        {
            use HasSsoIdentities;

            protected $table = 'custom_profile_users';

            protected $guarded = [];
        };

        config()->set('gatekeep.user_model', $customUserModel::class);

        Gatekeep::createUsersUsing(function (SsoConnection $connection, SsoUser $ssoUser) use ($customUserModel): Authenticatable {
            return $customUserModel::query()->create([
                'email' => $ssoUser->email,
                'first_name' => $ssoUser->firstName,
                'last_name' => $ssoUser->lastName,
            ]);
        });

        Gatekeep::updateUsersUsing(function (Authenticatable $account, SsoConnection $connection, SsoUser $ssoUser): bool {
            if (! $account instanceof Model) {
                return false;
            }

            if ($account->getAttribute('first_name') === $ssoUser->firstName && $account->getAttribute('last_name') === $ssoUser->lastName) {
                return false;
            }

            $account->forceFill([
                'first_name' => $ssoUser->firstName,
                'last_name' => $ssoUser->lastName,
            ])->save();

            return true;
        });

        $connection = ssoConnection();
        $provisioner = app(UserProvisioner::class);

        $created = $provisioner->provision($connection, new SsoUser(
            id: 'custom-sub-1',
            email: 'alice@acme.com',
            firstName: 'Alice',
            lastName: 'Adams',
            groups: [],
            raw: [],
        ));

        expect($created)->toBeInstanceOf($customUserModel::class)
            ->and($created->first_name)->toBe('Alice')
            ->and($created->last_name)->toBe('Adams')
            ->and(SsoIdentity::query()->where('subject', 'custom-sub-1')->exists())->toBeTrue();

        Event::assertDispatchedTimes(SsoUserProvisioned::class, 1);
        Event::assertNotDispatched(SsoUserUpdated::class);

        // No-op callback returning false does not dispatch SsoUserUpdated.
        $provisioner->provision($connection, new SsoUser(
            id: 'custom-sub-1',
            email: 'alice@acme.com',
            firstName: 'Alice',
            lastName: 'Adams',
            groups: [],
            raw: [],
        ));
        Event::assertNotDispatched(SsoUserUpdated::class);

        // Changed attributes return true and dispatch SsoUserUpdated.
        $updated = $provisioner->provision($connection, new SsoUser(
            id: 'custom-sub-1',
            email: 'alice@acme.com',
            firstName: 'Alicia',
            lastName: 'Adamson',
            groups: [],
            raw: [],
        ));

        expect($updated->is($created))->toBeTrue()
            ->and($updated->fresh()?->first_name)->toBe('Alicia')
            ->and($updated->fresh()?->last_name)->toBe('Adamson');
        Event::assertDispatchedTimes(SsoUserUpdated::class, 1);
    } finally {
        Schema::dropIfExists('custom_profile_users');
    }
});

it('uses findUserUsing for tenant-scoped lookup without falling back to global email lookup', function () {
    Schema::create('tenant_scoped_users', function (Blueprint $table): void {
        $table->id();
        $table->string('tenant_key');
        $table->string('name');
        $table->string('email');
        $table->timestamp('email_verified_at')->nullable();
        $table->string('password');
        $table->timestamps();
    });

    try {
        $tenantUserModel = new class extends AuthenticatableUser
        {
            use HasSsoIdentities;

            protected $table = 'tenant_scoped_users';

            protected $guarded = [];
        };

        config()->set('gatekeep.user_model', $tenantUserModel::class);

        $otherTenantUser = $tenantUserModel::query()->create([
            'tenant_key' => 'globex',
            'name' => 'Globex Alice',
            'email' => 'alice@acme.com',
            'password' => Hash::make('secret'),
        ]);

        $acmeTenantUser = $tenantUserModel::query()->create([
            'tenant_key' => 'acme',
            'name' => 'Acme Alice',
            'email' => 'alice@acme.com',
            'password' => Hash::make('secret'),
        ]);

        Gatekeep::findUserUsing(function (SsoConnection $connection, SsoUser $ssoUser) use ($tenantUserModel): ?Authenticatable {
            return $tenantUserModel::query()
                ->where('tenant_key', $connection->tenant_key)
                ->where('email', $ssoUser->email)
                ->first();
        });

        $acmeConnection = ssoConnection([
            'tenant_key' => 'acme',
            'domains' => ['acme.com'],
        ]);

        $linked = app(UserProvisioner::class)->provision($acmeConnection, new SsoUser(
            id: 'tenant-sub-1',
            email: 'alice@acme.com',
            firstName: 'Alice',
            lastName: 'Acme',
            groups: [],
            raw: [],
        ));

        expect($linked->is($acmeTenantUser))->toBeTrue()
            ->and($otherTenantUser->fresh()?->ssoIdentities()->exists())->toBeFalse();

        // When findUserUsing returns null (different tenant), it does not fall back to global lookup.
        $initechConnection = ssoConnection([
            'tenant_key' => 'initech',
            'name' => 'Initech',
            'domains' => ['initech.test'],
            'provisioning' => ['jit' => false],
        ]);
        $tenantUserModel::query()->create([
            'tenant_key' => 'other-tenant',
            'name' => 'Other Bob',
            'email' => 'bob@initech.test',
            'password' => Hash::make('secret'),
        ]);

        expect(fn () => app(UserProvisioner::class)->provision($initechConnection, new SsoUser(
            id: 'tenant-sub-2',
            email: 'bob@initech.test',
            firstName: 'Bob',
            lastName: 'Initech',
            groups: [],
            raw: [],
        )))->toThrow(ProvisioningDenied::class);
    } finally {
        Schema::dropIfExists('tenant_scoped_users');
    }
});

it('rejects non-model authenticatables returned by findUserUsing or createUsersUsing', function () {
    $connection = ssoConnection();

    Gatekeep::findUserUsing(fn (): Authenticatable => new GenericUser(['id' => 1, 'email' => 'alice@acme.com']));

    expect(fn () => app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'generic-1',
        email: 'alice@acme.com',
        firstName: 'Alice',
        lastName: 'Adams',
        groups: [],
        raw: [],
    )))->toThrow(ProvisioningDenied::class);

    Gatekeep::resetHooks();
    Gatekeep::createUsersUsing(fn (): Authenticatable => new GenericUser(['id' => 1, 'email' => 'alice@acme.com']));

    expect(fn () => app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'generic-2',
        email: 'alice@acme.com',
        firstName: 'Alice',
        lastName: 'Adams',
        groups: [],
        raw: [],
    )))->toThrow(ProvisioningDenied::class);
});

it('blocks oidc email auto-linking when email_verified is false or null before reaching createUsersUsing', function (?bool $emailVerified) {
    $connection = oidcConnection();
    $existing = User::query()->create([
        'name' => 'Existing Alice',
        'email' => 'alice@acme.com',
        'password' => Hash::make('secret'),
    ]);
    $finderCalled = false;
    $creatorCalled = false;

    Gatekeep::findUserUsing(function () use (&$finderCalled, $existing): Authenticatable {
        $finderCalled = true;

        return $existing;
    });

    Gatekeep::createUsersUsing(function (SsoConnection $conn, SsoUser $ssoUser) use (&$creatorCalled): Authenticatable {
        $creatorCalled = true;

        return User::query()->firstOrCreate(
            ['email' => $ssoUser->email],
            ['name' => 'Shadow Alice', 'password' => Hash::make('secret')],
        );
    });

    expect(fn () => app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'oidc-attacker',
        email: 'alice@acme.com',
        firstName: 'Attacker',
        lastName: 'User',
        groups: [],
        raw: [],
        emailVerified: $emailVerified,
    )))->toThrow(ProvisioningDenied::class);

    expect($finderCalled)->toBeTrue()
        ->and($creatorCalled)->toBeFalse()
        ->and($existing->fresh()?->ssoIdentities()->exists())->toBeFalse()
        ->and(SsoIdentity::query()->count())->toBe(0)
        ->and(User::query()->count())->toBe(1);
})->with([
    'false' => [false],
    'null' => [null],
]);

it('blocks unverified oidc shadow-user creation on multi-tenant tables without global email uniqueness', function (?bool $emailVerified) {
    Schema::create('tenant_unverified_users', function (Blueprint $table): void {
        $table->id();
        $table->string('tenant_key');
        $table->string('name');
        $table->string('email');
        $table->timestamp('email_verified_at')->nullable();
        $table->string('password');
        $table->timestamps();
    });

    try {
        $tenantUserModel = new class extends AuthenticatableUser
        {
            use HasSsoIdentities;

            protected $table = 'tenant_unverified_users';

            protected $guarded = [];
        };

        config()->set('gatekeep.user_model', $tenantUserModel::class);

        $existing = $tenantUserModel::query()->create([
            'tenant_key' => 'acme',
            'name' => 'Existing Alice',
            'email' => 'alice@acme.com',
            'password' => Hash::make('secret'),
        ]);

        Gatekeep::findUserUsing(fn (SsoConnection $connection, SsoUser $ssoUser): ?Authenticatable => $tenantUserModel::query()
            ->where('tenant_key', $connection->tenant_key)
            ->where('email', $ssoUser->email)
            ->first());

        $creatorCalled = false;
        Gatekeep::createUsersUsing(function (SsoConnection $connection, SsoUser $ssoUser) use (&$creatorCalled, $tenantUserModel): Authenticatable {
            $creatorCalled = true;

            return $tenantUserModel::query()->create([
                'tenant_key' => $connection->tenant_key,
                'name' => 'Duplicate Shadow',
                'email' => $ssoUser->email,
                'password' => Hash::make('secret'),
            ]);
        });

        $connection = oidcConnection([
            'tenant_key' => 'acme',
            'domains' => ['acme.com'],
        ]);

        expect(fn () => app(UserProvisioner::class)->provision($connection, new SsoUser(
            id: 'oidc-unverified-tenant',
            email: 'alice@acme.com',
            firstName: 'Attacker',
            lastName: 'User',
            groups: [],
            raw: [],
            emailVerified: $emailVerified,
        )))->toThrow(ProvisioningDenied::class);

        expect($creatorCalled)->toBeFalse()
            ->and($tenantUserModel::query()->count())->toBe(1)
            ->and($existing->fresh()?->ssoIdentities()->exists())->toBeFalse()
            ->and(SsoIdentity::query()->count())->toBe(0);
    } finally {
        Schema::dropIfExists('tenant_unverified_users');
    }
})->with([
    'false' => [false],
    'null' => [null],
]);

it('blocks unverified oidc login when an existing user matches email case-insensitively', function (?bool $emailVerified) {
    $connection = oidcConnection();
    $existing = User::query()->create([
        'name' => 'Existing Alice',
        'email' => 'alice@acme.com',
        'password' => Hash::make('secret'),
    ]);

    expect(fn () => app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'oidc-mixed-case',
        email: 'Alice@Acme.com',
        firstName: 'Attacker',
        lastName: 'User',
        groups: [],
        raw: [],
        emailVerified: $emailVerified,
    )))->toThrow(ProvisioningDenied::class);

    expect(User::query()->count())->toBe(1)
        ->and($existing->fresh()?->ssoIdentities()->exists())->toBeFalse()
        ->and(SsoIdentity::query()->count())->toBe(0);
})->with([
    'false' => [false],
    'null' => [null],
]);

it('links an existing user case-insensitively when oidc email is verified', function () {
    $connection = oidcConnection();
    $existing = User::query()->create([
        'name' => 'Existing Alice',
        'email' => 'alice@acme.com',
        'password' => Hash::make('secret'),
    ]);

    $account = app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'oidc-verified-mixed-case',
        email: 'Alice@Acme.com',
        firstName: 'Alice',
        lastName: 'Adams',
        groups: [],
        raw: [],
        emailVerified: true,
    ));

    expect($account->is($existing))->toBeTrue()
        ->and(User::query()->count())->toBe(1)
        ->and($existing->fresh()?->ssoIdentities()->where('subject', 'oidc-verified-mixed-case')->exists())->toBeTrue();
});

it('enforces connection domains for jit creation even when allowed_domains is omitted, null, empty, or wider', function (?array $provisioning) {
    $connection = ssoConnection([
        'domains' => ['acme.com'],
        'provisioning' => $provisioning,
    ]);

    expect(fn () => app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'foreign-jit',
        email: 'eve@evil.test',
        firstName: 'Eve',
        lastName: 'Foreign',
        groups: [],
        raw: [],
    )))->toThrow(ProvisioningDenied::class);

    expect(User::query()->count())->toBe(0)
        ->and(SsoIdentity::query()->count())->toBe(0);
})->with([
    'omitted provisioning' => [null],
    'explicit null allowed_domains' => [['jit' => true, 'allowed_domains' => null]],
    'empty allowed_domains' => [['jit' => true, 'allowed_domains' => []]],
    'allowed_domains outside connection domains' => [['jit' => true, 'allowed_domains' => ['evil.test']]],
]);

it('allows jit creation within connection domains when allowed_domains is null or empty', function (array $provisioning) {
    $connection = ssoConnection([
        'domains' => ['acme.com'],
        'provisioning' => $provisioning,
    ]);

    $account = app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'allowed-jit',
        email: 'alice@acme.com',
        firstName: 'Alice',
        lastName: 'Adams',
        groups: [],
        raw: [],
    ));

    expect($account->email)->toBe('alice@acme.com');
})->with([
    'null allowed_domains' => [['jit' => true, 'allowed_domains' => null]],
    'empty allowed_domains' => [['jit' => true, 'allowed_domains' => []]],
]);

it('recovers cleanly from a concurrent first-time login unique constraint violation on sso_identities and rolls back orphan users', function () {
    Event::fake([SsoUserProvisioned::class, SsoUserUpdated::class]);

    $connection = ssoConnection();
    $winningUser = null;

    // Simulate a concurrent request winning the race AFTER initial findIdentity() returns null
    // and BEFORE the losing request enters its DB::transaction() savepoint.
    Gatekeep::findUserUsing(function (SsoConnection $conn, SsoUser $ssoUser) use (&$winningUser): ?Authenticatable {
        $winningUser = User::query()->create([
            'name' => 'Alice Adams',
            'email' => 'winner-alice@acme.com',
            'password' => Hash::make('winner-secret'),
        ]);

        SsoIdentity::query()->create([
            'sso_connection_id' => $conn->id,
            'subject' => $ssoUser->id,
            'user_type' => $winningUser->getMorphClass(),
            'user_id' => $winningUser->getKey(),
        ]);

        return null;
    });

    // Losing request enters DB::transaction(), creates a duplicate user (different email so create() succeeds),
    // then hits UniqueConstraintViolationException on sso_identities(sso_connection_id, subject).
    $result = app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'race-subject-1',
        email: 'alice@acme.com',
        firstName: 'Alice',
        lastName: 'Adams',
        groups: [],
        raw: [],
    ));

    expect($winningUser)->toBeInstanceOf(User::class)
        ->and($result->is($winningUser))->toBeTrue()
        ->and(User::query()->count())->toBe(1)
        ->and(SsoIdentity::query()->count())->toBe(1);

    Event::assertNotDispatched(SsoUserProvisioned::class);
});

it('recovers cleanly when concurrent first-time login collides on users email unique constraint', function () {
    Event::fake([SsoUserProvisioned::class]);

    $connection = ssoConnection();
    $winningUser = null;

    Gatekeep::findUserUsing(function (SsoConnection $conn, SsoUser $ssoUser) use (&$winningUser): ?Authenticatable {
        $winningUser = User::query()->create([
            'name' => 'Alice Adams',
            'email' => $ssoUser->email,
            'password' => Hash::make('winner-secret'),
        ]);

        SsoIdentity::query()->create([
            'sso_connection_id' => $conn->id,
            'subject' => $ssoUser->id,
            'user_type' => $winningUser->getMorphClass(),
            'user_id' => $winningUser->getKey(),
        ]);

        return null;
    });

    $result = app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'race-subject-2',
        email: 'alice@acme.com',
        firstName: 'Alice',
        lastName: 'Adams',
        groups: [],
        raw: [],
    ));

    expect($winningUser)->toBeInstanceOf(User::class)
        ->and($result->is($winningUser))->toBeTrue()
        ->and(User::query()->count())->toBe(1)
        ->and(SsoIdentity::query()->count())->toBe(1);

    Event::assertNotDispatched(SsoUserProvisioned::class);
});

it('recovers cleanly from a concurrent first-time auto-link race on sso_identities', function () {
    $connection = ssoConnection();
    $existing = User::query()->create([
        'name' => 'Existing Alice',
        'email' => 'alice@acme.com',
        'password' => Hash::make('secret'),
    ]);

    Gatekeep::findUserUsing(function (SsoConnection $conn, SsoUser $ssoUser) use ($existing): Authenticatable {
        SsoIdentity::query()->create([
            'sso_connection_id' => $conn->id,
            'subject' => $ssoUser->id,
            'user_type' => $existing->getMorphClass(),
            'user_id' => $existing->getKey(),
        ]);

        return $existing;
    });

    $result = app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'race-link-subject',
        email: 'alice@acme.com',
        firstName: 'Alice',
        lastName: 'Adams',
        groups: [],
        raw: [],
    ));

    expect($result->is($existing))->toBeTrue()
        ->and($existing->fresh()?->name)->toBe('Alice Adams')
        ->and(SsoIdentity::query()->count())->toBe(1);
});

it('keeps provisioning hooks isolated to the container instance and resettable for octane safety', function () {
    $first = new GatekeepManager(app(DriverManager::class));
    $second = new GatekeepManager(app(DriverManager::class));

    $first->findUserUsing(fn (): ?Authenticatable => null)
        ->createUsersUsing(fn (): Authenticatable => new User)
        ->updateUsersUsing(fn (): bool => true);

    expect($first->userFinder())->not->toBeNull()
        ->and($first->userCreator())->not->toBeNull()
        ->and($first->userUpdater())->not->toBeNull()
        ->and($second->userFinder())->toBeNull()
        ->and($second->userCreator())->toBeNull()
        ->and($second->userUpdater())->toBeNull();

    $first->resetHooks();

    expect($first->userFinder())->toBeNull()
        ->and($first->userCreator())->toBeNull()
        ->and($first->userUpdater())->toBeNull();

    // Also verify DefaultUserProvisioner reads hooks from its injected container instance.
    $provisioner = new DefaultUserProvisioner($second);
    $account = $provisioner->provision(ssoConnection(), new SsoUser(
        id: 'octane-sub-1',
        email: 'octane@acme.com',
        firstName: 'Octane',
        lastName: 'Worker',
        groups: [],
        raw: [],
    ));

    expect($account)->toBeInstanceOf(User::class)
        ->and($account->name)->toBe('Octane Worker');
});

it('denies login when an existing identity points to a missing user and rolls back failed transactions', function () {
    $connection = ssoConnection();
    $user = User::query()->create([
        'name' => 'Deleted User',
        'email' => 'deleted@acme.com',
        'password' => Hash::make('secret'),
    ]);

    SsoIdentity::query()->create([
        'sso_connection_id' => $connection->id,
        'subject' => 'orphaned-subject',
        'user_type' => $user->getMorphClass(),
        'user_id' => $user->getKey(),
    ]);

    $user->delete();

    expect(fn () => app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'orphaned-subject',
        email: 'deleted@acme.com',
        firstName: 'Deleted',
        lastName: 'User',
        groups: [],
        raw: [],
    )))->toThrow(ProvisioningDenied::class);

    // If createUsersUsing returns an unsaved model without a key, link() throws and transaction rolls back.
    Gatekeep::createUsersUsing(function (): Authenticatable {
        User::query()->create([
            'name' => 'Side Effect User',
            'email' => 'side-effect@acme.com',
            'password' => Hash::make('secret'),
        ]);

        return new User(['email' => 'unsaved@acme.com']);
    });

    expect(fn () => app(UserProvisioner::class)->provision($connection, new SsoUser(
        id: 'unsaved-key-subject',
        email: 'unsaved@acme.com',
        firstName: 'Unsaved',
        lastName: 'User',
        groups: [],
        raw: [],
    )))->toThrow(ProvisioningDenied::class);

    expect(User::query()->where('email', 'side-effect@acme.com')->exists())->toBeFalse();
});

it('does not invoke updateUsersUsing when update_on_login is disabled', function () {
    config()->set('gatekeep.provisioning.update_on_login', false);
    $connection = ssoConnection();
    $updaterCalled = false;

    Gatekeep::updateUsersUsing(function () use (&$updaterCalled): bool {
        $updaterCalled = true;

        return true;
    });

    $provisioner = app(UserProvisioner::class);
    $provisioner->provision($connection, new SsoUser(
        id: 'no-update-sub',
        email: 'noupdate@acme.com',
        firstName: 'First',
        lastName: 'Login',
        groups: [],
        raw: [],
    ));
    $provisioner->provision($connection, new SsoUser(
        id: 'no-update-sub',
        email: 'noupdate@acme.com',
        firstName: 'Second',
        lastName: 'Login',
        groups: [],
        raw: [],
    ));

    expect($updaterCalled)->toBeFalse();
});

it('caps assembled display names to 255 characters for stock laravel users columns', function () {
    $connection = ssoConnection();
    $provisioner = app(UserProvisioner::class);

    $created = $provisioner->provision($connection, new SsoUser(
        id: 'long-name-sub',
        email: 'longname@acme.com',
        firstName: str_repeat('A', 200),
        lastName: str_repeat('B', 200),
        groups: [],
        raw: [],
    ));

    expect($created)->toBeInstanceOf(User::class)
        ->and(mb_strlen($created->name))->toBe(255)
        ->and($created->name)->toBe(str_repeat('A', 200).' '.str_repeat('B', 54));

    $updated = $provisioner->provision($connection, new SsoUser(
        id: 'long-name-sub',
        email: 'longname@acme.com',
        firstName: str_repeat('é', 180),
        lastName: str_repeat('ñ', 180),
        groups: [],
        raw: [],
    ));

    expect($updated->is($created))->toBeTrue()
        ->and(mb_strlen($updated->fresh()?->name ?? ''))->toBe(255)
        ->and($updated->fresh()?->name)->toBe(str_repeat('é', 180).' '.str_repeat('ñ', 74));
});
