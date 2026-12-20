<?php

declare(strict_types=1);

namespace Gatekeep\Http\Controllers;

use Gatekeep\Enums\Protocol;
use Gatekeep\Http\CompleteSsoLogin;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Saml\SamlSession;
use Gatekeep\Support\SafeRedirect;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

final class AssertionConsumerServiceController
{
    public function __construct(
        private readonly CompleteSsoLogin $completeLogin,
        private readonly SafeRedirect $redirects,
    ) {}

    public function __invoke(Request $request, string $connection): JsonResponse|RedirectResponse
    {
        return $this->completeLogin->handle(
            $request,
            $connection,
            Protocol::Saml,
            fn (SsoConnection $model, Request $callbackRequest): ?string => $this->returnTo($model->id, $callbackRequest),
        );
    }

    private function returnTo(string $connectionId, Request $request): ?string
    {
        $stored = session()->pull(SamlSession::returnTo($connectionId));
        $stored = is_string($stored) ? $this->redirects->sanitize($stored) : null;

        if ($stored !== null) {
            return $stored;
        }

        $relayState = $request->input('RelayState');

        return is_string($relayState) ? $this->redirects->sanitize($relayState) : null;
    }
}
