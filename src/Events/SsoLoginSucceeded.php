<?php

declare(strict_types=1);

namespace Gatekeep\Events;

final readonly class SsoLoginSucceeded
{
    public function __construct(
        public string $connectionId,
        public string $subject,
    ) {}
}
