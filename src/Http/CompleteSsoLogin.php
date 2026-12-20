<?php

declare(strict_types=1);

namespace Gatekeep\Http;

use Closure;
use Gatekeep\Contracts\ConnectionRepository;
use Gatekeep\Contracts\ProtocolDriver;
use Gatekeep\Contracts\UserProvisioner;
use Gatekeep\DriverManager;
use Gatekeep\Enums\Protocol;
use Gatekeep\Events\SsoLoginAttempting;
use Gatekeep\Events\SsoLoginFailed;
use Gatekeep\Events\SsoLoginSucceeded;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Support\SafeRedirect;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use InvalidArgumentException;

final class CompleteSsoLogin
{
    public function __construct(
        private readonly Container $container,
        private readonly ConnectionRepository $connections,
        private readonly DriverManager $drivers,
        private readonly SafeRedirect $redirects,
        private readonly LoginAttemptWriter $attempts,
    ) {}

    /**
     * @param  Closure(SsoConnection, Request): ?string  $resolveReturnTo
     */
    public function handle(
        Request $request,
        string $connection,
        Protocol $protocol,
        Closure $resolveReturnTo,
    ): JsonResponse|RedirectResponse {
        $model = $this->connections->find($connection);

        if ($model === null || ! $model->enabled || $model->protocol !== $protocol) {
            return $this->attempts->unknownConnection($model?->id, $request);
        }

        $subject = null;

        try {
            $ssoUser = $this->driver($model->protocol)->handleCallback($model, $request);
            $subject = $ssoUser->id;
            Event::dispatch(new SsoLoginAttempting($model->id, $subject));
            $account = $this->provision($model, $ssoUser);
            $guard = config('gatekeep.guard', 'web');
            Auth::guard(is_string($guard) && $guard !== '' ? $guard : 'web')->login($account);
            $request->session()->regenerate();
            $this->attempts->record($model->id, 'succeeded', null, $request);
            Event::dispatch(new SsoLoginSucceeded($model->id, $subject));

            return redirect()->to($this->destination($resolveReturnTo($model, $request)));
        } catch (SsoException $exception) {
            Event::dispatch(new SsoLoginFailed($model->id, $subject, $exception->errorCode()));

            return $this->attempts->failure($model->id, $exception, $request);
        }
    }

    private function driver(Protocol $protocol): ProtocolDriver
    {
        try {
            $driver = $this->drivers->driver($protocol->value);
        } catch (InvalidArgumentException) {
            throw new SsoException('This SSO protocol is not available.');
        }

        if (! $driver instanceof ProtocolDriver) {
            throw new SsoException('This SSO protocol is not available.');
        }

        return $driver;
    }

    private function provision(SsoConnection $connection, SsoUser $user): Authenticatable
    {
        return $this->container->make(UserProvisioner::class)->provision($connection, $user);
    }

    private function destination(?string $returnTo): string
    {
        $safeReturnTo = $this->redirects->sanitize($returnTo);

        if ($safeReturnTo !== null) {
            return $safeReturnTo;
        }

        $home = config('gatekeep.home', '/dashboard');
        $safeHome = $this->redirects->sanitize(is_string($home) ? $home : null);

        return $safeHome ?? '/';
    }
}
