<?php

declare(strict_types=1);

namespace Gatekeep\Exceptions;

use Throwable;

final class StateMismatch extends SsoException
{
    public function __construct(string $message = 'The OIDC state does not match this login.', int $code = 0, ?Throwable $previous = null)
    {
        parent::__construct($message, $code, $previous);
    }

    public function errorCode(): string
    {
        return 'state_mismatch';
    }
}
