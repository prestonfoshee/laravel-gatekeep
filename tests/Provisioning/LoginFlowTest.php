<?php

declare(strict_types=1);

use Gatekeep\Events\SsoLoginAttempting;
use Gatekeep\Events\SsoLoginFailed;
use Gatekeep\Events\SsoLoginSucceeded;
use Gatekeep\Events\SsoUserProvisioned;
use Gatekeep\Models\SsoIdentity;
use Gatekeep\Tests\Fixtures\User;
use Gatekeep\Tests\Support\SamlResponseFactory;
use Gatekeep\Tests\Support\StaticProvisioner;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\URL;

beforeEach(function () {
    config()->set('app.url', 'http://localhost');
    config()->set('auth.providers.users.model', User::class);
    config()->set('auth.defaults.guard', 'web');
    config()->set('gatekeep.user_model', User::class);
    URL::forceRootUrl('http://localhost');
});

it('provisions and logs in from a signed assertion', function () {
    Event::fake([
        SsoLoginAttempting::class,
        SsoLoginSucceeded::class,
        SsoLoginFailed::class,
        SsoUserProvisioned::class,
    ]);

    $connection = samlConnection();
    $before = session()->getId();
    $requestId = startSamlLogin($connection, ['return_to' => '/account']);

    $response = postSamlAssertion($connection, SamlResponseFactory::xml(samlAssertionOptions($connection, $requestId)));

    $response->assertRedirect('/account');
    $this->assertAuthenticated();

    $user = User::query()->where('email', 'alice@acme.com')->first();

    expect(session()->getId())->not->toBe($before)
        ->and($user)->not->toBeNull()
        ->and($user?->name)->toBe('Alice Adams')
        ->and($user?->email_verified_at)->not->toBeNull()
        ->and(SsoIdentity::query()->where('subject', 'alice@acme.com')->where('user_id', $user?->getKey())->exists())->toBeTrue()
        ->and(Auth::user()?->email)->toBe('alice@acme.com');

    Event::assertDispatched(SsoLoginAttempting::class, fn (SsoLoginAttempting $event): bool => $event->connectionId === $connection->id && $event->subject === 'alice@acme.com' && loginEventIsSafe($event));
    Event::assertDispatched(SsoUserProvisioned::class, fn (SsoUserProvisioned $event): bool => $event->subject === 'alice@acme.com' && loginEventIsSafe($event));
    Event::assertDispatched(SsoLoginSucceeded::class, fn (SsoLoginSucceeded $event): bool => $event->subject === 'alice@acme.com' && loginEventIsSafe($event));
    Event::assertNotDispatched(SsoLoginFailed::class);
});

it('dispatches a failed login without the assertion payload', function () {
    Event::fake([SsoLoginFailed::class, SsoLoginSucceeded::class]);
    $connection = samlConnection();
    $requestId = startSamlLogin($connection);

    $response = postSamlAssertion($connection, SamlResponseFactory::xml(samlAssertionOptions($connection, $requestId, [
        'sign' => false,
    ])));

    $response->assertJsonPath('error_code', 'invalid_signature');

    Event::assertDispatched(SsoLoginFailed::class, function (SsoLoginFailed $event) use ($connection): bool {
        $encoded = json_encode($event);

        return $event->connectionId === $connection->id
            && $event->subject === null
            && $event->errorCode === 'invalid_signature'
            && is_string($encoded)
            && ! str_contains($encoded, 'SAMLResponse')
            && ! str_contains($encoded, 'samlp:Response');
    });
    Event::assertNotDispatched(SsoLoginSucceeded::class);
});

it('uses the provisioner class configured for the package', function () {
    config()->set('gatekeep.provisioning.provisioner', StaticProvisioner::class);
    $connection = samlConnection();
    $requestId = startSamlLogin($connection);

    $response = postSamlAssertion($connection, SamlResponseFactory::xml(samlAssertionOptions($connection, $requestId)));

    $response->assertRedirect();
    $this->assertAuthenticatedAs(User::query()->where('email', 'provisioned-by-custom@acme.com')->first());
    expect(SsoIdentity::query()->count())->toBe(0)
        ->and(Auth::user()?->email)->toBe('provisioned-by-custom@acme.com');
});

function loginEventIsSafe(object $event): bool
{
    $encoded = json_encode($event);

    return is_string($encoded)
        && ! str_contains($encoded, 'SAMLResponse')
        && ! str_contains($encoded, 'samlp:Response')
        && ! str_contains($encoded, 'PRIVATE KEY');
}
