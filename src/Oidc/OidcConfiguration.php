<?php

declare(strict_types=1);

namespace Gatekeep\Oidc;

final readonly class OidcConfiguration
{
    /**
     * @param  list<string>  $scopes
     */
    public function __construct(
        public string $issuer,
        public string $clientId,
        public string $clientSecret,
        public string $redirectUri,
        public array $scopes,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'issuer' => $this->issuer,
            'clientId' => $this->clientId,
            'redirectUri' => $this->redirectUri,
            'scopes' => $this->scopes,
        ];
    }
}
