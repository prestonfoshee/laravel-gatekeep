<?php

declare(strict_types=1);

namespace Gatekeep\Admin\Http\Requests;

use Gatekeep\Admin\Http\Requests\Concerns\AuthorizesSso;
use Gatekeep\Admin\Support\ConnectionInput;
use Gatekeep\Enums\Protocol;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;

final class ConnectionRequest extends FormRequest
{
    use AuthorizesSso;

    protected function prepareForValidation(): void
    {
        $attributeMap = $this->nested('attribute_map');
        $provisioning = $this->nested('provisioning');
        $saml = $this->nested('saml');
        $oidc = $this->nested('oidc');

        $this->merge([
            'domains' => $this->stringList($this->input('domains')),
            'attribute_map' => $attributeMap,
            'provisioning' => $provisioning,
            'saml' => $saml,
            'oidc' => $oidc,
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    public function rules(): array
    {
        return [
            'name' => ['required', 'string', 'max:255'],
            'protocol' => ['required', Rule::in(['saml', 'oidc'])],
            'enabled' => ['required', 'boolean'],
            'domains' => ['required', 'array', 'min:1', 'max:20'],
            'domains.*' => ['required', 'string', 'max:255'],
            'attribute_map' => ['required', 'array'],
            'attribute_map.preset' => ['required', Rule::in(['okta', 'entra', 'google', 'generic'])],
            'attribute_map.email' => ['nullable', 'string', 'max:2000'],
            'attribute_map.first_name' => ['nullable', 'string', 'max:2000'],
            'attribute_map.last_name' => ['nullable', 'string', 'max:2000'],
            'attribute_map.groups' => ['nullable', 'string', 'max:2000'],
            'provisioning' => ['required', 'array'],
            'provisioning.jit' => ['required', 'boolean'],
            'provisioning.update_on_login' => ['required', 'boolean'],
            'provisioning.enforce_sso' => ['required', 'boolean'],
            'provisioning.default_role' => ['nullable', 'string', 'max:100'],
            'provisioning.allowed_domains' => ['nullable', 'string', 'max:2000'],
            'saml' => ['required', 'array'],
            'saml.idp_entity_id' => ['nullable', 'string', 'max:2048'],
            'saml.sso_url' => ['nullable', 'string', 'max:2048'],
            'saml.x509_certs' => ['nullable', 'string', 'max:200000'],
            'saml.allow_idp_initiated' => ['nullable', 'boolean'],
            'saml.sp_entity_id' => ['nullable', 'string', 'max:2048'],
            'saml.metadata_url' => ['nullable', 'string', 'max:2048'],
            'oidc' => ['required', 'array'],
            'oidc.issuer' => ['nullable', 'string', 'max:2048'],
            'oidc.client_id' => ['nullable', 'string', 'max:255'],
            'oidc.client_secret' => ['nullable', 'string', 'max:4096'],
            'oidc.redirect_uri' => ['nullable', 'string', 'max:2048'],
            'oidc.scopes' => ['nullable', 'string', 'max:500'],
        ];
    }

    public function toInput(): ConnectionInput
    {
        $data = $this->validated();
        $protocol = Protocol::tryFrom($this->text($data['protocol'] ?? null));

        if ($protocol === null) {
            throw ValidationException::withMessages([
                'protocol' => 'Choose SAML or OIDC.',
            ]);
        }

        $attributeMap = $this->nested($data['attribute_map'] ?? null, already: true);
        $provisioning = $this->nested($data['provisioning'] ?? null, already: true);
        $saml = $this->nested($data['saml'] ?? null, already: true);
        $oidc = $this->nested($data['oidc'] ?? null, already: true);
        $preset = $this->text($attributeMap['preset'] ?? null);

        if (! in_array($preset, ['okta', 'entra', 'google', 'generic'], true)) {
            throw ValidationException::withMessages([
                'attribute_map.preset' => 'Choose an attribute preset.',
            ]);
        }

        return new ConnectionInput(
            name: $this->text($data['name'] ?? null),
            protocol: $protocol,
            enabled: $this->boolValue($data['enabled'] ?? null),
            domains: $this->stringList($data['domains'] ?? null),
            attributeMap: [
                'preset' => $preset,
                'email' => $this->text($attributeMap['email'] ?? null),
                'first_name' => $this->text($attributeMap['first_name'] ?? null),
                'last_name' => $this->text($attributeMap['last_name'] ?? null),
                'groups' => $this->text($attributeMap['groups'] ?? null),
            ],
            provisioning: [
                'jit' => $this->boolValue($provisioning['jit'] ?? null),
                'update_on_login' => $this->boolValue($provisioning['update_on_login'] ?? null),
                'enforce_sso' => $this->boolValue($provisioning['enforce_sso'] ?? null),
                'default_role' => $this->text($provisioning['default_role'] ?? null),
                'allowed_domains' => $this->text($provisioning['allowed_domains'] ?? null),
            ],
            saml: [
                'idp_entity_id' => $this->text($saml['idp_entity_id'] ?? null),
                'sso_url' => $this->text($saml['sso_url'] ?? null),
                'x509_certs' => $this->text($saml['x509_certs'] ?? null, trim: false),
                'allow_idp_initiated' => $this->boolValue($saml['allow_idp_initiated'] ?? null),
                'sp_entity_id' => $this->text($saml['sp_entity_id'] ?? null),
                'metadata_url' => $this->text($saml['metadata_url'] ?? null),
            ],
            oidc: [
                'issuer' => $this->text($oidc['issuer'] ?? null),
                'client_id' => $this->text($oidc['client_id'] ?? null),
                'client_secret' => is_string($oidc['client_secret'] ?? null) ? $oidc['client_secret'] : '',
                'redirect_uri' => $this->text($oidc['redirect_uri'] ?? null),
                'scopes' => $this->text($oidc['scopes'] ?? null),
            ],
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function nested(mixed $value, bool $already = false): array
    {
        if (! $already) {
            $value = $this->input(is_string($value) ? $value : '');
        }

        if (! is_array($value)) {
            return [];
        }

        $nested = [];

        foreach ($value as $key => $item) {
            if (is_string($key)) {
                $nested[$key] = $item;
            }
        }

        return $nested;
    }

    /**
     * @return list<string>
     */
    private function stringList(mixed $value): array
    {
        if (is_string($value)) {
            $split = preg_split('/\s*[\n,]+\s*/', trim($value));
            $value = is_array($split) ? $split : [];
        }

        if (! is_array($value)) {
            return [];
        }

        $items = [];

        foreach ($value as $item) {
            if (is_string($item) && trim($item) !== '') {
                $items[] = trim($item);
            }
        }

        return $items;
    }

    private function text(mixed $value, bool $trim = true): string
    {
        if (! is_string($value)) {
            return '';
        }

        return $trim ? trim($value) : $value;
    }

    private function boolValue(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        return filter_var($value, FILTER_VALIDATE_BOOLEAN) === true;
    }
}
