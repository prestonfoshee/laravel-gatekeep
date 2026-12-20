<?php

declare(strict_types=1);

namespace Gatekeep\Http\Controllers;

use Gatekeep\Contracts\ConnectionRepository;
use Gatekeep\Contracts\ProtocolDriver;
use Gatekeep\DriverManager;
use Gatekeep\Enums\Protocol;
use Gatekeep\Exceptions\SsoException;
use Gatekeep\Http\LoginAttemptWriter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use InvalidArgumentException;

final class MetadataController
{
    public function __construct(
        private readonly ConnectionRepository $connections,
        private readonly DriverManager $drivers,
        private readonly LoginAttemptWriter $attempts,
    ) {}

    public function __invoke(Request $request, string $connection): JsonResponse|Response
    {
        $model = $this->connections->find($connection);

        if ($model === null || $model->protocol !== Protocol::Saml) {
            return $this->attempts->unknownConnection($model?->id, $request);
        }

        try {
            $response = $this->driver($model->protocol)->metadata($model);
        } catch (SsoException $exception) {
            return $this->attempts->failure($model->id, $exception, $request);
        }

        if ($response === null) {
            return response()->json([
                'message' => 'Metadata is not available for this connection.',
            ], 404);
        }

        return $response;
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
