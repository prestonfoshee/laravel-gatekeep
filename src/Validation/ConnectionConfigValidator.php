<?php

declare(strict_types=1);

namespace Gatekeep\Validation;

use Gatekeep\Enums\Protocol;
use Illuminate\Contracts\Validation\Factory as ValidationFactory;
use Illuminate\Validation\ValidationException;

/**
 * Validates the encrypted per-connection config for one protocol.
 *
 * Callers that are not an HTTP form still get {@see ValidationException},
 * the same failure a FormRequest would raise.
 */
final class ConnectionConfigValidator
{
    public function __construct(private readonly ValidationFactory $validation) {}

    /**
     * @param  array<string, mixed>  $config
     * @return array<string, mixed>
     */
    public function validate(Protocol $protocol, array $config): array
    {
        /** @var array<string, mixed> $validated */
        $validated = $this->validation->make($config, $this->rules($protocol))->validate();

        return $validated;
    }

    /**
     * @return array<string, mixed>
     */
    private function rules(Protocol $protocol): array
    {
        return match ($protocol) {
            Protocol::Oidc => [
                'issuer' => ['required', 'string', 'max:2048', 'url', 'starts_with:https://'],
                'client_id' => ['required', 'string', 'max:255'],
                'client_secret' => ['required', 'string', 'max:4096'],
                'redirect_uri' => ['sometimes', 'nullable', 'string', 'max:2048', 'url', 'starts_with:https://'],
                'scopes' => ['sometimes', 'array', 'max:20'],
                'scopes.*' => ['string', 'max:100'],
            ],
            Protocol::Saml => [
                'idp_entity_id' => ['required', 'string', 'max:2048'],
                'sso_url' => ['required', 'string', 'max:2048', 'url', 'starts_with:https://'],
                'x509_certs' => ['required', 'array', 'min:1'],
                'x509_certs.*' => ['required', 'string'],
                'sp_entity_id' => ['sometimes', 'nullable', 'string', 'max:2048'],
                'allow_idp_initiated' => ['sometimes', 'boolean'],
            ],
        };
    }
}
