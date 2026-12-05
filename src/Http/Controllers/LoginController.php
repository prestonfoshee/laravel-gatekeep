<?php

declare(strict_types=1);

namespace Gatekeep\Http\Controllers;

use Gatekeep\Contracts\ConnectionRepository;
use Gatekeep\Contracts\ProtocolDriver;
use Gatekeep\DriverManager;
use Gatekeep\Enums\Protocol;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Http\LoginAttemptWriter;
use Gatekeep\ValueObjects\LoginIntent;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use InvalidArgumentException;

final class LoginController
{
    public function __construct(
        private readonly ConnectionRepository $connections,
        private readonly DriverManager $drivers,
        private readonly LoginAttemptWriter $attempts,
    ) {}

    public function __invoke(Request $request, string $connection): JsonResponse|RedirectResponse
    {
        $model = $this->connections->find($connection);

        if ($model === null || ! $model->enabled) {
            return $this->attempts->unknownConnection($model?->id, $request);
        }

        $returnTo = $request->query('return_to');
        $intent = new LoginIntent(
            returnTo: is_string($returnTo) ? $returnTo : null,
            forceAuthn: $request->boolean('force_authn'),
        );

        try {
            return $this->driver($model->protocol)->redirect($model, $intent);
        } catch (SsoException $exception) {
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
}
