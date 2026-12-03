<?php

declare(strict_types=1);

namespace Gatekeep\Oidc;

final readonly class DiscoveryDocument
{
    public function __construct(
        public string $issuer,
        public string $authorizationEndpoint,
        public string $tokenEndpoint,
        public string $jwksUri,
        public ?string $userinfoEndpoint,
    ) {}
}
