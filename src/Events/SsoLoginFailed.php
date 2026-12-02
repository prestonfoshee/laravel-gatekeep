<?php

declare(strict_types=1);

namespace Gatekeep\Events;

final readonly class SsoLoginFailed
{
    public function __construct(
        public string $connectionId,
        public ?string $subject,
        public string $errorCode,
    ) {}
}
