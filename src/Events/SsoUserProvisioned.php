<?php

declare(strict_types=1);

namespace Gatekeep\Events;

final readonly class SsoUserProvisioned
{
    public function __construct(
        public string $connectionId,
        public string $subject,
    ) {}
}
