<?php

declare(strict_types=1);

namespace Gatekeep\Oidc;

final class OidcSession
{
    public static function transaction(string $connectionId): string
    {
        return 'gatekeep.oidc.transaction.'.$connectionId;
    }

    public static function returnTo(string $connectionId): string
    {
        return 'gatekeep.oidc.return_to.'.$connectionId;
    }
}
