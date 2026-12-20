<?php

declare(strict_types=1);

use Gatekeep\Contracts\ProtocolDriver;
use Gatekeep\DriverManager;
use Gatekeep\Enums\Protocol;
use Gatekeep\Events\SsoLoginAttempting;
use Gatekeep\Events\SsoLoginFailed;
use Gatekeep\Events\SsoLoginSucceeded;
use Gatekeep\Facades\Gatekeep;
use Gatekeep\Models\LoginAttempt;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Oidc\OidcSession;
use Gatekeep\Saml\SamlSession;
use Gatekeep\Tests\Fixtures\User;
use Gatekeep\ValueObjects\LoginIntent;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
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

it('dispatches saml login, metadata, and acs through a custom Gatekeep::extend driver', function () {
    Event::fake([
        SsoLoginAttempting::class,
        SsoLoginSucceeded::class,
        SsoLoginFailed::class,
    ]);

    $connection = samlConnection();
    $driver = new class implements ProtocolDriver
    {
        /**
         * @var list<string>
         */
        public array $calls = [];

        public function protocol(): Protocol
        {
            return Protocol::Saml;
        }

        public function redirect(SsoConnection $connection, LoginIntent $intent): RedirectResponse
        {
            $this->calls[] = 'redirect:'.$connection->id.':'.($intent->returnTo ?? '');

            return redirect()->away('https://custom-saml.example.test/sso');
        }

        public function handleCallback(SsoConnection $connection, Request $request): SsoUser
        {
            $this->calls[] = 'callback:'.$connection->id;

            return new SsoUser(
                id: 'custom-saml-subject',
                email: 'alice@acme.com',
                firstName: 'Alice',
                lastName: 'Custom',
                groups: [],
                raw: [],
            );
        }

        public function metadata(SsoConnection $connection): ?Response
        {
            $this->calls[] = 'metadata:'.$connection->id;

            return response('<CustomMetadata />', 200, [
                'Content-Type' => 'application/samlmetadata+xml',
            ]);
        }
    };

    Gatekeep::extend('saml', fn (): ProtocolDriver => $driver);

    $this->get('/sso/'.$connection->id.'/login?return_to=/billing')
        ->assertRedirect('https://custom-saml.example.test/sso');

    $this->get('/sso/saml/'.$connection->id.'/metadata')
        ->assertOk()
        ->assertSee('<CustomMetadata />', false);

    $before = session()->getId();

    $this->withSession([SamlSession::returnTo($connection->id) => 'https://evil.example/phish'])
        ->post('/sso/saml/'.$connection->id.'/acs', [
            'RelayState' => '/custom-saml-home',
        ])
        ->assertRedirect('/custom-saml-home');

    $this->assertAuthenticated();
    $user = User::query()->where('email', 'alice@acme.com')->first();

    expect($driver->calls)->toBe([
        'redirect:'.$connection->id.':/billing',
        'metadata:'.$connection->id,
        'callback:'.$connection->id,
    ])
        ->and(session()->getId())->not->toBe($before)
        ->and($user)->not->toBeNull()
        ->and($user?->name)->toBe('Alice Custom')
        ->and(Auth::user()?->email)->toBe('alice@acme.com')
        ->and(LoginAttempt::query()->where('sso_connection_id', $connection->id)->where('status', 'succeeded')->exists())->toBeTrue();

    Event::assertDispatched(SsoLoginAttempting::class, fn (SsoLoginAttempting $event): bool => $event->connectionId === $connection->id && $event->subject === 'custom-saml-subject');
    Event::assertDispatched(SsoLoginSucceeded::class, fn (SsoLoginSucceeded $event): bool => $event->connectionId === $connection->id && $event->subject === 'custom-saml-subject');
    Event::assertNotDispatched(SsoLoginFailed::class);
});

it('dispatches oidc login and callback through a custom Gatekeep::extend driver', function () {
    Event::fake([
        SsoLoginAttempting::class,
        SsoLoginSucceeded::class,
        SsoLoginFailed::class,
    ]);

    $connection = oidcConnection();
    $driver = new class implements ProtocolDriver
    {
        /**
         * @var list<string>
         */
        public array $calls = [];

        public function protocol(): Protocol
        {
            return Protocol::Oidc;
        }

        public function redirect(SsoConnection $connection, LoginIntent $intent): RedirectResponse
        {
            $this->calls[] = 'redirect:'.$connection->id.':'.($intent->returnTo ?? '');

            return redirect()->away('https://custom-oidc.example.test/authorize');
        }

        public function handleCallback(SsoConnection $connection, Request $request): SsoUser
        {
            $this->calls[] = 'callback:'.$connection->id;

            return new SsoUser(
                id: 'custom-oidc-subject',
                email: 'bob@acme.com',
                firstName: 'Bob',
                lastName: 'Custom',
                groups: [],
                raw: [],
                emailVerified: true,
            );
        }

        public function metadata(SsoConnection $connection): ?Response
        {
            return null;
        }
    };

    Gatekeep::extend('oidc', fn (): ProtocolDriver => $driver);

    $this->get('/sso/'.$connection->id.'/login?return_to=/workspace')
        ->assertRedirect('https://custom-oidc.example.test/authorize');

    $before = session()->getId();

    $this->withSession([OidcSession::returnTo($connection->id) => '/workspace'])
        ->get('/sso/oidc/'.$connection->id.'/callback?code=custom&state=custom')
        ->assertRedirect('/workspace');

    $this->assertAuthenticated();
    $user = User::query()->where('email', 'bob@acme.com')->first();

    expect($driver->calls)->toBe([
        'redirect:'.$connection->id.':/workspace',
        'callback:'.$connection->id,
    ])
        ->and(session()->getId())->not->toBe($before)
        ->and($user)->not->toBeNull()
        ->and($user?->name)->toBe('Bob Custom')
        ->and($user?->email_verified_at)->not->toBeNull()
        ->and(Auth::user()?->email)->toBe('bob@acme.com')
        ->and(LoginAttempt::query()->where('sso_connection_id', $connection->id)->where('status', 'succeeded')->exists())->toBeTrue();

    Event::assertDispatched(SsoLoginAttempting::class, fn (SsoLoginAttempting $event): bool => $event->connectionId === $connection->id && $event->subject === 'custom-oidc-subject');
    Event::assertDispatched(SsoLoginSucceeded::class, fn (SsoLoginSucceeded $event): bool => $event->connectionId === $connection->id && $event->subject === 'custom-oidc-subject');
    Event::assertNotDispatched(SsoLoginFailed::class);
});

it('rejects a non-ProtocolDriver extension cleanly across login, metadata, acs, and oidc callback', function () {
    Event::fake([SsoLoginFailed::class, SsoLoginSucceeded::class]);

    $saml = samlConnection(['domains' => ['saml.acme.com']]);
    $oidc = oidcConnection(['domains' => ['oidc.acme.com']]);

    Gatekeep::extend('saml', fn (): stdClass => new stdClass);
    Gatekeep::extend('oidc', fn (): stdClass => new stdClass);

    $this->get('/sso/'.$saml->id.'/login')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');

    $this->get('/sso/saml/'.$saml->id.'/metadata')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');

    $this->post('/sso/saml/'.$saml->id.'/acs')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');

    $this->get('/sso/'.$oidc->id.'/login')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');

    $this->get('/sso/oidc/'.$oidc->id.'/callback')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');

    $this->assertGuest();

    Event::assertDispatched(SsoLoginFailed::class, fn (SsoLoginFailed $event): bool => $event->connectionId === $saml->id && $event->subject === null && $event->errorCode === 'sso_error');
    Event::assertDispatched(SsoLoginFailed::class, fn (SsoLoginFailed $event): bool => $event->connectionId === $oidc->id && $event->subject === null && $event->errorCode === 'sso_error');
    Event::assertNotDispatched(SsoLoginSucceeded::class);
});

it('rejects metadata and callbacks cleanly when the protocol driver is unregistered', function () {
    $saml = samlConnection(['domains' => ['saml.acme.com']]);
    $oidc = oidcConnection(['domains' => ['oidc.acme.com']]);

    app()->instance(DriverManager::class, new DriverManager(app()));

    $this->get('/sso/saml/'.$saml->id.'/metadata')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');

    $this->post('/sso/saml/'.$saml->id.'/acs')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');

    $this->get('/sso/oidc/'.$oidc->id.'/callback')
        ->assertStatus(422)
        ->assertJsonPath('error_code', 'sso_error');

    $this->assertGuest();
});

it('returns 404 json when a custom saml driver returns null from metadata', function () {
    $connection = samlConnection();

    Gatekeep::extend('saml', fn (): ProtocolDriver => new class implements ProtocolDriver
    {
        public function protocol(): Protocol
        {
            return Protocol::Saml;
        }

        public function redirect(SsoConnection $connection, LoginIntent $intent): RedirectResponse
        {
            return redirect()->away('https://custom-saml.example.test/sso');
        }

        public function handleCallback(SsoConnection $connection, Request $request): SsoUser
        {
            return new SsoUser(
                id: 'sub-1',
                email: 'alice@acme.com',
                firstName: null,
                lastName: null,
                groups: [],
                raw: [],
            );
        }

        public function metadata(SsoConnection $connection): ?Response
        {
            return null;
        }
    });

    $this->get('/sso/saml/'.$connection->id.'/metadata')
        ->assertNotFound()
        ->assertJsonStructure(['message']);

    expect(LoginAttempt::query()->where('sso_connection_id', $connection->id)->exists())->toBeFalse();
});
