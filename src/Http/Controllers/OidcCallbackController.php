<?php

declare(strict_types=1);

namespace Gatekeep\Http\Controllers;

use Gatekeep\Enums\Protocol;
use Gatekeep\Http\CompleteSsoLogin;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Oidc\OidcSession;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

final class OidcCallbackController
{
    public function __construct(
        private readonly CompleteSsoLogin $completeLogin,
    ) {}

    public function __invoke(Request $request, string $connection): JsonResponse|RedirectResponse
    {
        return $this->completeLogin->handle(
            $request,
            $connection,
            Protocol::Oidc,
            static function (SsoConnection $model): ?string {
                $stored = session()->pull(OidcSession::returnTo($model->id));

                return is_string($stored) ? $stored : null;
            },
        );
    }
}
