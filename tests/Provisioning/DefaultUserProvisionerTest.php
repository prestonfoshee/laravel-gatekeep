<?php

declare(strict_types=1);

use Gatekeep\Contracts\UserProvisioner;
use Gatekeep\Events\SsoUserProvisioned;
use Gatekeep\Events\SsoUserUpdated;
use Gatekeep\Exceptions\ProvisioningDenied;
use Gatekeep\Facades\Gatekeep;
use Gatekeep\Models\SsoIdentity;
use Gatekeep\Provisioning\DefaultUserProvisioner;
use Gatekeep\Tests\Fixtures\User;
use Gatekeep\Tests\Support\StaticProvisioner;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;

beforeEach(function () {
    config()->set('gatekeep.user_model', User::class);
    config()->set('gatekeep.provisioning.jit', true);
    config()->set('gatekeep.provisioning.update_on_login', true);
    config()->set('gatekeep.provisioning.provisioner', DefaultUserProvisioner::class);
});

it('creates a user and identity on the first login', function () {
    Event::fake([SsoUserProvisioned::class, SsoUserUpdated::class]);
    $connection = ssoConnection();

    $account = provisioner()->provision($connection, ssoUser());

    expect($account)->toBeInstanceOf(User::class)
        ->and($account->email)->toBe('alice@acme.com')
        ->and($account->name)->toBe('Alice Adams')
        ->and($account->email_verified_at)->not->toBeNull()
        ->and(Hash::isHashed($account->password))->toBeTrue()
        ->and(User::query()->count())->toBe(1)
        ->and(SsoIdentity::query()->count())->toBe(1)
        ->and($account->ssoIdentities()->count())->toBe(1)
        ->and(SsoIdentity::query()->first()?->subject)->toBe('subject-1');

    Event::assertDispatched(SsoUserProvisioned::class, function (SsoUserProvisioned $event) use ($connection): bool {
        return $event->connectionId === $connection->id
            && $event->subject === 'subject-1'
            && provisionerEventIsSafe($event);
    });
    Event::assertNotDispatched(SsoUserUpdated::class);
});

it('updates the display name on the second login and keeps the same identity', function () {
    Event::fake([SsoUserProvisioned::class, SsoUserUpdated::class]);
    $connection = ssoConnection();
    $provisioner = provisioner();

    $first = $provisioner->provision($connection, ssoUser());
    $second = $provisioner->provision($connection, ssoUser(firstName: 'Alicia', lastName: 'Adamson'));

    expect($second->is($first))->toBeTrue()
        ->and($second->fresh()?->name)->toBe('Alicia Adamson')
        ->and(User::query()->count())->toBe(1)
        ->and(SsoIdentity::query()->count())->toBe(1);

    Event::assertDispatchedTimes(SsoUserProvisioned::class, 1);
    Event::assertDispatchedTimes(SsoUserUpdated::class, 1);
});

it('links an existing user only when the email domain belongs to the connection', function () {
    $connection = ssoConnection();
    $existing = User::query()->create(['email' => 'alice@acme.com', 'name' => 'Old Name', 'password' => 'secret']);

    $account = provisioner()->provision($connection, ssoUser(firstName: 'Alice', lastName: 'Adams'));

    expect($account->is($existing))->toBeTrue()
        ->and(User::query()->count())->toBe(1)
        ->and($existing->fresh()?->ssoIdentities()->where('subject', 'subject-1')->exists())->toBeTrue()
        ->and($existing->fresh()?->name)->toBe('Alice Adams');
});

it('refuses to link or jit-create a user from a foreign domain', function () {
    $connection = ssoConnection();
    $foreign = User::query()->create(['email' => 'eve@evil.test', 'name' => 'Eve', 'password' => 'secret']);

    expect(fn () => provisioner()->provision($connection, ssoUser(email: 'eve@evil.test')))
        ->toThrow(ProvisioningDenied::class);

    expect($foreign->fresh()?->ssoIdentities()->exists())->toBeFalse()
        ->and(User::query()->count())->toBe(1)
        ->and(SsoIdentity::query()->count())->toBe(0);
});

it('denies an unknown user when jit is off', function () {
    config()->set('gatekeep.provisioning.jit', false);
    $connection = ssoConnection();

    expect(fn () => provisioner()->provision($connection, ssoUser()))
        ->toThrow(ProvisioningDenied::class);

    expect(User::query()->count())->toBe(0)
        ->and(SsoIdentity::query()->count())->toBe(0);
});

it('lets the connection provisioning json override the global flags', function () {
    config()->set('gatekeep.provisioning.jit', true);
    config()->set('gatekeep.provisioning.update_on_login', false);
    $connection = ssoConnection([
        'provisioning' => [
            'jit' => false,
            'update_on_login' => true,
        ],
    ]);
    $existing = User::query()->create(['email' => 'alice@acme.com', 'name' => 'Old Name', 'password' => 'secret']);

    $account = provisioner()->provision($connection, ssoUser(firstName: 'Alice', lastName: null));

    expect($account->is($existing))->toBeTrue()
        ->and($existing->fresh()?->name)->toBe('Alice');

    $blocked = ssoConnection([
        'tenant_key' => 'blocked',
        'name' => 'Blocked',
        'domains' => ['blocked.test'],
        'provisioning' => ['jit' => false],
    ]);

    expect(fn () => provisioner()->provision($blocked, ssoUser(id: 'other', email: 'a@blocked.test')))
        ->toThrow(ProvisioningDenied::class);
});

it('refuses to create a user outside the connection allowed domains', function () {
    $connection = ssoConnection([
        'domains' => ['acme.com', 'extra.test'],
        'provisioning' => ['allowed_domains' => ['acme.com']],
    ]);
    $existing = User::query()->create(['email' => 'bob@extra.test', 'name' => 'Bob', 'password' => 'secret']);

    expect(fn () => provisioner()->provision($connection, ssoUser(email: 'bob@extra.test')))
        ->toThrow(ProvisioningDenied::class);

    expect($existing->fresh()?->ssoIdentities()->exists())->toBeFalse()
        ->and(User::query()->count())->toBe(1);
});

it('passes mapped groups to the hook and ignores them when no hook is set', function () {
    $connection = ssoConnection();
    $seen = null;

    Gatekeep::mapGroupsUsing(function (array $groups, User $user, $mappedConnection) use (&$seen, $connection): void {
        $seen = [$groups, $user->email, $mappedConnection->is($connection)];
    });

    provisioner()->provision($connection, ssoUser(groups: ['employees', 'admins']));

    expect($seen)->toBe([['employees', 'admins'], 'alice@acme.com', true]);
});

it('leaves an existing user unchanged when updates are disabled', function () {
    config()->set('gatekeep.provisioning.update_on_login', false);
    $connection = ssoConnection();
    $provisioner = provisioner();

    $first = $provisioner->provision($connection, ssoUser());
    $second = $provisioner->provision($connection, ssoUser(firstName: 'Alicia', lastName: 'Adamson'));

    expect($second->is($first))->toBeTrue()
        ->and($second->fresh()?->name)->toBe('Alice Adams');
});

it('skips the update event when the assertion has no names', function () {
    Event::fake([SsoUserUpdated::class]);
    $connection = ssoConnection();
    $provisioner = provisioner();

    $provisioner->provision($connection, ssoUser());
    $provisioner->provision($connection, ssoUser(firstName: null, lastName: null));

    Event::assertNotDispatched(SsoUserUpdated::class);
});

it('denies provisioning when allowed domains are not a list of domains', function (mixed $allowed) {
    $connection = ssoConnection([
        'provisioning' => ['allowed_domains' => $allowed],
    ]);

    expect(fn () => provisioner()->provision($connection, ssoUser()))
        ->toThrow(ProvisioningDenied::class);
})->with([
    'not a list' => 'acme.com',
    'not strings' => [[15]],
]);

it('denies provisioning when the user model is not an authenticatable model', function () {
    config()->set('gatekeep.user_model', stdClass::class);

    expect(fn () => provisioner()->provision(ssoConnection(), ssoUser()))
        ->toThrow(ProvisioningDenied::class);
});

it('resolves a custom provisioner class from config', function () {
    config()->set('gatekeep.provisioning.provisioner', StaticProvisioner::class);

    $provisioner = app(UserProvisioner::class);
    $account = $provisioner->provision(ssoConnection(), ssoUser());

    expect($provisioner)->toBeInstanceOf(StaticProvisioner::class)
        ->and($account->email)->toBe('provisioned-by-custom@acme.com')
        ->and(SsoIdentity::query()->count())->toBe(0);
});

function provisioner(): DefaultUserProvisioner
{
    $resolved = app(UserProvisioner::class);

    expect($resolved)->toBeInstanceOf(DefaultUserProvisioner::class);

    return $resolved;
}

/**
 * @param  list<string>  $groups
 */
function ssoUser(
    string $id = 'subject-1',
    string $email = 'alice@acme.com',
    ?string $firstName = 'Alice',
    ?string $lastName = 'Adams',
    array $groups = [],
    ?bool $emailVerified = null,
): SsoUser {
    return new SsoUser(
        id: $id,
        email: $email,
        firstName: $firstName,
        lastName: $lastName,
        groups: $groups,
        raw: ['secret' => 'RAW-ASSERTION-SECRET'],
        emailVerified: $emailVerified,
    );
}

function provisionerEventIsSafe(object $event): bool
{
    $encoded = json_encode($event);

    return is_string($encoded)
        && ! str_contains($encoded, 'RAW-ASSERTION-SECRET')
        && ! str_contains($encoded, 'samlp:Response')
        && ! str_contains($encoded, 'PRIVATE KEY');
}
