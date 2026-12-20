<?php

declare(strict_types=1);

use Gatekeep\Events\SsoLoginAttempting;
use Gatekeep\Events\SsoLoginFailed;
use Gatekeep\Events\SsoLoginSucceeded;
use Gatekeep\Events\SsoUserProvisioned;
use Gatekeep\Models\LoginAttempt;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Models\SsoIdentity;
use Gatekeep\Oidc\OidcDriver;
use Gatekeep\Oidc\OidcSession;
use Gatekeep\Tests\Fixtures\User;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\URL;
use Illuminate\Testing\TestResponse;

beforeEach(function () {
    config()->set('app.url', 'http://localhost');
    config()->set('auth.providers.users.model', User::class);
    config()->set('auth.defaults.guard', 'web');
    config()->set('gatekeep.user_model', User::class);
    URL::forceRootUrl('http://localhost');
    Cache::flush();
});

it('discovers an oidc connection from the email domain', function () {
    $connection = oidcConnection();

    $this->post('/sso/discover', [
        'email' => 'alice@acme.com',
        'return_to' => '/account',
    ])->assertRedirect(route('gatekeep.login', [
        'connection' => $connection,
        'return_to' => '/account',
    ]));
});

it('logs in and provisions from an authorization code', function () {
    Event::fake([
        SsoLoginAttempting::class,
        SsoLoginSucceeded::class,
        SsoLoginFailed::class,
        SsoUserProvisioned::class,
    ]);

    $seen = null;
    Gatekeep::mapGroupsUsing(function (array $groups) use (&$seen): void {
        $seen = $groups;
    });

    $connection = oidcConnection();
    $before = session()->getId();
    $started = startOidcLogin($connection);
    $token = oidcIdToken([
        'nonce' => $started['nonce'],
        'email' => 'token@acme.com',
        'given_name' => 'Token',
    ]);
    $tokenRequest = null;

    fakeOidc(function (Request $request) use ($token, &$tokenRequest) {
        $path = parse_url($request->url(), PHP_URL_PATH);

        if (is_string($path) && str_ends_with($path, '/token')) {
            $tokenRequest = $request->data();
        }

        return oidcHttp($request, ['id_token' => $token]);
    });

    $response = callbackOidc($connection, $started['state']);

    $response->assertRedirect('/account');
    $this->assertAuthenticated();

    $user = User::query()->where('email', 'alice@acme.com')->first();
    $verifier = $started['verifier'];
    $challenge = is_string($verifier)
        ? rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=')
        : null;

    expect(session()->getId())->not->toBe($before)
        ->and($user)->not->toBeNull()
        ->and($user?->name)->toBe('Alice Adams')
        ->and($user?->email_verified_at)->not->toBeNull()
        ->and(SsoIdentity::query()->where('subject', 'user-1')->where('user_id', $user?->getKey())->exists())->toBeTrue()
        ->and(Auth::user()?->email)->toBe('alice@acme.com')
        ->and($seen)->toBe(['engineering'])
        ->and(queryValue($started['location'], 'response_type'))->toBe('code')
        ->and(queryValue($started['location'], 'code_challenge_method'))->toBe('S256')
        ->and(queryValue($started['location'], 'code_challenge'))->toBe($challenge)
        ->and(queryValue($started['location'], 'state'))->toBe($started['state'])
        ->and(queryValue($started['location'], 'nonce'))->toBe($started['nonce'])
        ->and(queryValue($started['location'], 'scope'))->toBe('openid email profile')
        ->and($started['location'])->not->toContain('gatekeep-secret')
        ->and($tokenRequest)->toMatchArray([
            'grant_type' => 'authorization_code',
            'code' => 'auth-code',
            'client_id' => 'gatekeep-client',
            'client_secret' => 'gatekeep-secret',
            'code_verifier' => $verifier,
            'redirect_uri' => queryValue($started['location'], 'redirect_uri'),
        ]);

    Http::assertSent(function (Request $request): bool {
        $path = parse_url($request->url(), PHP_URL_PATH);

        return is_string($path)
            && str_ends_with($path, '/userinfo')
            && $request->hasHeader('Authorization', 'Bearer access-token-value');
    });

    Event::assertDispatched(SsoLoginAttempting::class, fn (SsoLoginAttempting $event): bool => $event->connectionId === $connection->id && $event->subject === 'user-1' && oidcEventIsSafe($event));
    Event::assertDispatched(SsoUserProvisioned::class, fn (SsoUserProvisioned $event): bool => $event->subject === 'user-1' && oidcEventIsSafe($event));
    Event::assertDispatched(SsoLoginSucceeded::class, fn (SsoLoginSucceeded $event): bool => $event->subject === 'user-1' && oidcEventIsSafe($event));
    Event::assertNotDispatched(SsoLoginFailed::class);

    callbackOidc($connection, $started['state'])->assertJsonPath('error_code', 'state_mismatch');
    expect(app(OidcDriver::class)->metadata($connection))->toBeNull();
});

it('asks the provider to prompt for login when authentication is forced', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection, ['force_authn' => '1']);

    expect(queryValue($started['location'], 'prompt'))->toBe('login');
});

it('drops an unsafe return path', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection, ['return_to' => 'https://evil.example/phish']);
    $token = oidcIdToken(['nonce' => $started['nonce']]);

    fakeOidc(fn (Request $request) => oidcHttp($request, ['id_token' => $token]));

    callbackOidc($connection, $started['state'])->assertRedirect('/dashboard');
    expect(session(OidcSession::returnTo($connection->id)))->toBeNull();
});

it('rejects a callback state that does not match the session', function () {
    Event::fake([SsoLoginFailed::class, SsoLoginSucceeded::class]);
    $connection = oidcConnection();
    startOidcLogin($connection);
    fakeOidc(fn () => Http::response('', 404));

    $response = callbackOidc($connection, 'not-the-state');

    $response->assertJsonPath('error_code', 'state_mismatch');
    Http::assertNothingSent();
    $this->assertGuest();
    Event::assertDispatched(SsoLoginFailed::class, fn (SsoLoginFailed $event): bool => $event->connectionId === $connection->id && $event->subject === null && $event->errorCode === 'state_mismatch' && oidcEventIsSafe($event));
    Event::assertNotDispatched(SsoLoginSucceeded::class);
    expect(LoginAttempt::query()->where('error_code', 'state_mismatch')->exists())->toBeTrue();
});

it('rejects a nonce that does not match the session', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);

    rejectOidc($connection, $started, ['nonce' => 'not-the-nonce'], 'nonce_mismatch');
});

it('rejects an id token from the wrong issuer', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);

    rejectOidc($connection, $started, [
        'nonce' => $started['nonce'],
        'iss' => 'https://evil.example',
    ], 'issuer_mismatch');
});

it('rejects an id token for the wrong audience', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);

    rejectOidc($connection, $started, [
        'nonce' => $started['nonce'],
        'aud' => 'other-client',
    ], 'audience_mismatch');
});

it('rejects an expired id token', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);

    rejectOidc($connection, $started, [
        'nonce' => $started['nonce'],
        'exp' => time() - 3600,
    ], 'expired_assertion');
});

it('rejects an unsigned id token', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);
    $token = oidcUnsignedToken(['nonce' => $started['nonce']], 'none');

    fakeOidc(fn (Request $request) => oidcHttp($request, ['id_token' => $token]));

    callbackOidc($connection, $started['state'])
        ->assertJsonPath('error_code', 'invalid_signature');
    Http::assertNotSent(fn (Request $request): bool => str_ends_with(oidcRequestPath($request), '/jwks'));
    $this->assertGuest();
});

it('rejects an hmac id token', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);
    $token = oidcUnsignedToken(['nonce' => $started['nonce']], 'HS256');

    fakeOidc(fn (Request $request) => oidcHttp($request, ['id_token' => $token]));

    callbackOidc($connection, $started['state'])
        ->assertJsonPath('error_code', 'invalid_signature');
    Http::assertNotSent(fn (Request $request): bool => str_ends_with(oidcRequestPath($request), '/jwks'));
    $this->assertGuest();
});

it('refreshes jwks once when the key id is unknown and then fails', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);
    $token = oidcIdToken(['nonce' => $started['nonce']], 'key-1');
    $calls = 0;

    fakeOidc(function (Request $request) use ($token, &$calls) {
        if (str_ends_with(oidcRequestPath($request), '/jwks')) {
            $calls++;

            return Http::response(oidcJwks('other-key'));
        }

        return oidcHttp($request, ['id_token' => $token]);
    });

    callbackOidc($connection, $started['state'])
        ->assertJsonPath('error_code', 'invalid_signature');

    expect($calls)->toBe(2);
    $this->assertGuest();
});

it('uses a refreshed jwks when the key id was missing from the cache', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);
    $token = oidcIdToken(['nonce' => $started['nonce']]);
    $calls = 0;

    fakeOidc(function (Request $request) use ($token, &$calls) {
        if (str_ends_with(oidcRequestPath($request), '/jwks')) {
            $calls++;

            return Http::response($calls === 1 ? oidcJwks('other-key') : oidcJwks('key-1'));
        }

        return oidcHttp($request, ['id_token' => $token]);
    });

    callbackOidc($connection, $started['state'])->assertRedirect('/account');

    expect($calls)->toBe(2);
    $this->assertAuthenticated();
});

it('rejects a replayed id token identifier', function () {
    $connection = oidcConnection();
    $first = startOidcLogin($connection);
    $firstToken = oidcIdToken([
        'nonce' => $first['nonce'],
        'jti' => 'login-1',
    ]);

    fakeOidc(fn (Request $request) => oidcHttp($request, ['id_token' => $firstToken]));
    callbackOidc($connection, $first['state'])->assertRedirect('/account');

    $second = startOidcLogin($connection);
    $secondToken = oidcIdToken([
        'nonce' => $second['nonce'],
        'jti' => 'login-1',
    ]);

    fakeOidc(fn (Request $request) => oidcHttp($request, ['id_token' => $secondToken]));

    callbackOidc($connection, $second['state'])->assertJsonPath('error_code', 'replay_detected');
    expect(SsoIdentity::query()->count())->toBe(1);
});

it('rejects userinfo for a different subject', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);
    $token = oidcIdToken(['nonce' => $started['nonce']]);

    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'id_token' => $token,
        'userinfo' => [
            'sub' => 'someone-else',
            'email' => 'alice@acme.com',
        ],
    ]));

    callbackOidc($connection, $started['state'])
        ->assertJsonPath('error_code', 'invalid_signature');
    $this->assertGuest();
    expect(User::query()->count())->toBe(0);
});

it('does not fetch an issuer that is not https', function () {
    $connection = oidcConnection([
        'config' => [
            'issuer' => 'http://idp.acme.test',
            'client_id' => 'gatekeep-client',
            'client_secret' => 'gatekeep-secret',
        ],
    ]);
    fakeOidc(fn () => Http::response('', 404));

    $this->get(route('gatekeep.login', $connection, false))
        ->assertJsonPath('error_code', 'sso_error');
    Http::assertNothingSent();
});

it('does not redirect to a private authorization endpoint', function () {
    $connection = oidcConnection();
    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'discovery' => array_replace(oidcDiscovery(), [
            'authorization_endpoint' => 'https://127.0.0.1/authorize',
        ]),
    ]));

    $response = $this->get(route('gatekeep.login', $connection, false));

    $response->assertJsonPath('error_code', 'sso_error');
    expect($response->headers->get('Location'))->toBeNull();
});

it('does not redirect to an authorization endpoint whose hostname resolves to a private ip', function () {
    $connection = oidcConnection();
    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'discovery' => array_replace(oidcDiscovery(), [
            'authorization_endpoint' => 'https://internal.acme.test/authorize',
        ]),
    ]), [
        'idp.acme.test' => ['1.1.1.1'],
        'internal.acme.test' => ['10.0.0.1'],
    ]);

    $response = $this->get(route('gatekeep.login', $connection, false));

    $response->assertJsonPath('error_code', 'sso_error');
    expect($response->headers->get('Location'))->toBeNull();
});

it('reuses the cached discovery document between oidc redirect and callback', function () {
    $connection = oidcConnection();
    $discoveryCalls = 0;

    fakeOidc(function (Request $request) use (&$discoveryCalls) {
        if (str_ends_with(oidcRequestPath($request), '/.well-known/openid-configuration')) {
            $discoveryCalls++;
        }

        return oidcHttp($request);
    });

    $response = $this->get(route('gatekeep.login', [
        'connection' => $connection->id,
        'return_to' => '/account',
    ], false));
    $response->assertRedirect();
    $location = (string) $response->headers->get('Location');
    $state = queryValue($location, 'state');
    $nonce = queryValue($location, 'nonce');
    $token = oidcIdToken(['nonce' => $nonce]);

    fakeOidc(function (Request $request) use ($token, &$discoveryCalls) {
        if (str_ends_with(oidcRequestPath($request), '/.well-known/openid-configuration')) {
            $discoveryCalls++;
        }

        return oidcHttp($request, ['id_token' => $token]);
    });

    callbackOidc($connection, $state)->assertRedirect('/account');

    expect($discoveryCalls)->toBe(1);
    $this->assertAuthenticated();
});

it('rejects a discovery document for a different issuer', function () {
    $connection = oidcConnection();
    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'discovery' => array_replace(oidcDiscovery(), [
            'issuer' => 'https://evil.example',
        ]),
    ]));

    $this->get(route('gatekeep.login', $connection, false))
        ->assertJsonPath('error_code', 'issuer_mismatch');
});

it('rejects an oidc callback for a saml connection', function () {
    $connection = samlConnection();

    $this->get(route('gatekeep.oidc.callback', $connection, false))
        ->assertNotFound()
        ->assertJsonPath('error_code', 'unknown_connection');
});

it('rate limits the oidc callback', function () {
    config()->set('gatekeep.rate_limits.acs_per_minute', 1);
    $connection = oidcConnection();

    $this->get(route('gatekeep.oidc.callback', $connection, false))->assertStatus(422);
    $this->get(route('gatekeep.oidc.callback', $connection, false))->assertStatus(429);
});

it('populates emailVerified from the boolean email_verified claim and rejects non-boolean values', function (mixed $claimValue, ?bool $expected) {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);
    $discovery = oidcDiscovery();
    unset($discovery['userinfo_endpoint']);

    $claims = [
        'nonce' => $started['nonce'],
        'email' => 'alice@acme.com',
        'given_name' => 'Alice',
        'family_name' => 'Adams',
    ];

    if ($claimValue !== '__omit__') {
        $claims['email_verified'] = $claimValue;
    }

    $token = oidcIdToken($claims);

    Cache::flush();
    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'discovery' => $discovery,
        'id_token' => $token,
    ]));

    $request = Illuminate\Http\Request::create(route('gatekeep.oidc.callback', $connection), 'GET', [
        'state' => $started['state'],
        'code' => 'auth-code',
    ]);

    $ssoUser = app(OidcDriver::class)->handleCallback($connection, $request);

    expect($ssoUser->emailVerified)->toBe($expected);
})->with([
    'boolean true' => [true, true],
    'boolean false' => [false, false],
    'omitted' => ['__omit__', null],
    'string true' => ['true', null],
    'integer one' => [1, null],
]);

it('blocks oidc auto-linking when email_verified is false or omitted', function (?bool $emailVerified) {
    $connection = oidcConnection();
    $existing = User::query()->create([
        'name' => 'Existing Alice',
        'email' => 'alice@acme.com',
        'password' => 'secret',
    ]);
    $started = startOidcLogin($connection);
    $token = oidcIdToken(['nonce' => $started['nonce']]);
    $userinfo = [
        'sub' => 'user-1',
        'email' => 'alice@acme.com',
        'given_name' => 'Alice',
        'family_name' => 'Adams',
    ];

    if ($emailVerified !== null) {
        $userinfo['email_verified'] = $emailVerified;
    }

    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'id_token' => $token,
        'userinfo' => $userinfo,
    ]));

    callbackOidc($connection, $started['state'])
        ->assertStatus(403)
        ->assertJsonPath('error_code', 'provisioning_denied');

    $this->assertGuest();
    expect($existing->fresh()?->ssoIdentities()->exists())->toBeFalse()
        ->and(SsoIdentity::query()->count())->toBe(0);
})->with([
    'explicitly false' => [false],
    'omitted' => [null],
]);

it('links an existing user during oidc login when email_verified is true', function () {
    $connection = oidcConnection();
    $existing = User::query()->create([
        'name' => 'Existing Alice',
        'email' => 'alice@acme.com',
        'password' => 'secret',
    ]);
    $started = startOidcLogin($connection);
    $token = oidcIdToken(['nonce' => $started['nonce']]);

    fakeOidc(fn (Request $request) => oidcHttp($request, ['id_token' => $token]));

    callbackOidc($connection, $started['state'])->assertRedirect('/account');

    $this->assertAuthenticatedAs($existing);
    expect($existing->fresh()?->ssoIdentities()->where('subject', 'user-1')->exists())->toBeTrue()
        ->and($existing->fresh()?->name)->toBe('Alice Adams');
});

it('clears stale id token email_verified when userinfo changes email without email_verified', function () {
    $connection = oidcConnection();
    $victim = User::query()->create([
        'name' => 'Victim User',
        'email' => 'victim@acme.com',
        'password' => 'secret',
    ]);
    $started = startOidcLogin($connection);
    $token = oidcIdToken([
        'nonce' => $started['nonce'],
        'email' => 'attacker@acme.com',
        'email_verified' => true,
    ]);

    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'id_token' => $token,
        'userinfo' => [
            'sub' => 'user-1',
            'email' => 'victim@acme.com',
            'given_name' => 'Attacker',
            'family_name' => 'User',
        ],
    ]));

    callbackOidc($connection, $started['state'])
        ->assertStatus(403)
        ->assertJsonPath('error_code', 'provisioning_denied');

    $this->assertGuest();
    expect($victim->fresh()?->ssoIdentities()->exists())->toBeFalse()
        ->and(SsoIdentity::query()->count())->toBe(0);

    // Also verify JIT creation does not mark the unverified userinfo email as verified.
    $victim->delete();
    $second = startOidcLogin($connection);
    $secondToken = oidcIdToken([
        'sub' => 'user-2',
        'nonce' => $second['nonce'],
        'email' => 'attacker@acme.com',
        'email_verified' => true,
    ]);

    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'id_token' => $secondToken,
        'userinfo' => [
            'sub' => 'user-2',
            'email' => 'new-unverified@acme.com',
            'given_name' => 'New',
            'family_name' => 'User',
        ],
    ]));

    $request = Illuminate\Http\Request::create(route('gatekeep.oidc.callback', $connection), 'GET', [
        'state' => $second['state'],
        'code' => 'auth-code',
    ]);
    $ssoUser = app(OidcDriver::class)->handleCallback($connection, $request);

    expect($ssoUser->email)->toBe('new-unverified@acme.com')
        ->and($ssoUser->emailVerified)->toBeNull();
});

it('preserves id token email_verified when userinfo repeats the same email without email_verified', function () {
    $connection = oidcConnection();
    $started = startOidcLogin($connection);
    $token = oidcIdToken([
        'nonce' => $started['nonce'],
        'email' => 'alice@acme.com',
        'email_verified' => true,
    ]);

    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'id_token' => $token,
        'userinfo' => [
            'sub' => 'user-1',
            'email' => 'alice@acme.com',
            'given_name' => 'Alice',
            'family_name' => 'Adams',
        ],
    ]));

    $request = Illuminate\Http\Request::create(route('gatekeep.oidc.callback', $connection), 'GET', [
        'state' => $started['state'],
        'code' => 'auth-code',
    ]);
    $ssoUser = app(OidcDriver::class)->handleCallback($connection, $request);

    expect($ssoUser->email)->toBe('alice@acme.com')
        ->and($ssoUser->emailVerified)->toBeTrue();
});

it('does not propagate email_verified when attribute_map resolves email from a different claim', function () {
    $connection = oidcConnection([
        'attribute_map' => [
            'email' => 'custom_email',
        ],
    ]);
    $victim = User::query()->create([
        'name' => 'Victim User',
        'email' => 'victim@acme.com',
        'password' => 'secret',
    ]);

    $started = startOidcLogin($connection);
    $discovery = oidcDiscovery();
    unset($discovery['userinfo_endpoint']);
    $token = oidcIdToken([
        'nonce' => $started['nonce'],
        'email' => 'verified@acme.com',
        'email_verified' => true,
        'custom_email' => 'victim@acme.com',
        'given_name' => 'Attacker',
        'family_name' => 'User',
    ]);

    Cache::flush();
    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'discovery' => $discovery,
        'id_token' => $token,
    ]));

    $request = Illuminate\Http\Request::create(route('gatekeep.oidc.callback', $connection), 'GET', [
        'state' => $started['state'],
        'code' => 'auth-code',
    ]);
    $ssoUser = app(OidcDriver::class)->handleCallback($connection, $request);

    expect($ssoUser->email)->toBe('victim@acme.com')
        ->and($ssoUser->emailVerified)->toBeNull();

    // End-to-end callback refuses to auto-link the existing victim account.
    $second = startOidcLogin($connection);
    $secondToken = oidcIdToken([
        'nonce' => $second['nonce'],
        'email' => 'verified@acme.com',
        'email_verified' => true,
        'custom_email' => 'victim@acme.com',
    ]);

    Cache::flush();
    fakeOidc(fn (Request $request) => oidcHttp($request, [
        'discovery' => $discovery,
        'id_token' => $secondToken,
    ]));

    callbackOidc($connection, $second['state'])
        ->assertStatus(403)
        ->assertJsonPath('error_code', 'provisioning_denied');

    $this->assertGuest();
    expect($victim->fresh()?->ssoIdentities()->exists())->toBeFalse()
        ->and(SsoIdentity::query()->count())->toBe(0);
});

/**
 * @param  array<string, mixed>  $query
 * @return array{location: string, state: string, nonce: string, verifier: string|null}
 */
function startOidcLogin(SsoConnection $connection, array $query = []): array
{
    fakeOidc(fn (Request $request) => oidcHttp($request));

    $response = test()->get(route('gatekeep.login', array_replace([
        'connection' => $connection->id,
        'return_to' => '/account',
    ], $query), false));
    $response->assertRedirect();
    $location = (string) $response->headers->get('Location');
    $stored = session(OidcSession::transaction($connection->id));
    $state = queryValue($location, 'state');
    $nonce = queryValue($location, 'nonce');

    expect($state)->toBeString()->not->toBe('')
        ->and($nonce)->toBeString()->not->toBe('');

    return [
        'location' => $location,
        'state' => $state,
        'nonce' => $nonce,
        'verifier' => is_array($stored) && is_string($stored['code_verifier'] ?? null) ? $stored['code_verifier'] : null,
    ];
}

function callbackOidc(SsoConnection $connection, string $state): TestResponse
{
    return test()->get(route('gatekeep.oidc.callback', [
        'connection' => $connection->id,
        'code' => 'auth-code',
        'state' => $state,
    ], false));
}

/**
 * @param  array{location: string, state: string, nonce: string, verifier: string|null}  $started
 * @param  array<string, mixed>  $claims
 */
function rejectOidc(SsoConnection $connection, array $started, array $claims, string $errorCode): void
{
    Event::fake([SsoLoginFailed::class]);
    $token = oidcIdToken($claims);

    fakeOidc(fn (Request $request) => oidcHttp($request, ['id_token' => $token]));

    $response = callbackOidc($connection, $started['state']);

    $response->assertJsonPath('error_code', $errorCode);
    test()->assertGuest();
    expect(LoginAttempt::query()->where('sso_connection_id', $connection->id)->where('error_code', $errorCode)->exists())->toBeTrue()
        ->and(oidcResponseIsSafe($response, $token))->toBeTrue();
    Event::assertDispatched(SsoLoginFailed::class, fn (SsoLoginFailed $event): bool => $event->subject === null && $event->errorCode === $errorCode && oidcEventIsSafe($event));
}

function oidcRequestPath(Request $request): string
{
    $path = parse_url($request->url(), PHP_URL_PATH);

    return is_string($path) ? $path : '';
}

function oidcEventIsSafe(object $event): bool
{
    $encoded = json_encode($event);

    return is_string($encoded)
        && ! str_contains($encoded, 'gatekeep-secret')
        && ! str_contains($encoded, 'access-token-value')
        && ! str_contains($encoded, 'eyJ');
}

function oidcResponseIsSafe(TestResponse $response, string $token): bool
{
    $encoded = json_encode($response->json());

    return is_string($encoded)
        && ! str_contains($encoded, 'gatekeep-secret')
        && ! str_contains($encoded, $token)
        && ! str_contains($encoded, 'access-token-value');
}
