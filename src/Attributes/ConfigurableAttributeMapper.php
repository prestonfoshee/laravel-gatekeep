<?php

declare(strict_types=1);

namespace Gatekeep\Attributes;

use Gatekeep\Contracts\AttributeMapper;
use Gatekeep\Models\SsoConnection;
use Gatekeep\ValueObjects\MappedAttributes;

final class ConfigurableAttributeMapper implements AttributeMapper
{
    public function map(SsoConnection $connection, array $rawAttributes): MappedAttributes
    {
        $preset = $this->preset($connection);
        $overrides = $this->overrides($connection);

        $email = $this->first($rawAttributes, $overrides['email'] ?? $preset['email']);
        $firstName = $this->first($rawAttributes, $overrides['first_name'] ?? $preset['first_name']);
        $lastName = $this->first($rawAttributes, $overrides['last_name'] ?? $preset['last_name']);
        $groups = $this->many($rawAttributes, $overrides['groups'] ?? $preset['groups']);

        $attributes = [];

        if ($email !== null) {
            $attributes['email'] = $email;
        }

        if ($firstName !== null) {
            $attributes['first_name'] = $firstName;
        }

        if ($lastName !== null) {
            $attributes['last_name'] = $lastName;
        }

        if ($groups !== []) {
            $attributes['groups'] = $groups;
        }

        return new MappedAttributes(
            email: $email,
            firstName: $firstName,
            lastName: $lastName,
            groups: $groups,
            attributes: $attributes,
        );
    }

    /**
     * @return array{email: list<string>, first_name: list<string>, last_name: list<string>, groups: list<string>}
     */
    private function preset(SsoConnection $connection): array
    {
        $name = 'generic';
        $map = $connection->attribute_map;

        if (is_array($map) && is_string($map['preset'] ?? null) && $map['preset'] !== '') {
            $name = $map['preset'];
        }

        return match ($name) {
            'okta' => [
                'email' => ['email', 'login'],
                'first_name' => ['firstName'],
                'last_name' => ['lastName'],
                'groups' => ['groups', 'Group'],
            ],
            'entra' => [
                'email' => [
                    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
                    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
                ],
                'first_name' => [
                    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
                ],
                'last_name' => [
                    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
                ],
                'groups' => [
                    'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
                ],
            ],
            'google' => [
                'email' => ['email'],
                'first_name' => ['given_name'],
                'last_name' => ['family_name'],
                'groups' => ['groups'],
            ],
            default => [
                'email' => ['email', 'mail', 'Email'],
                'first_name' => ['first_name', 'firstName', 'givenName', 'given_name'],
                'last_name' => ['last_name', 'lastName', 'surname', 'family_name', 'familyName'],
                'groups' => ['groups', 'group', 'Groups'],
            ],
        };
    }

    /**
     * @return array{email?: list<string>, first_name?: list<string>, last_name?: list<string>, groups?: list<string>}
     */
    private function overrides(SsoConnection $connection): array
    {
        $map = $connection->attribute_map;

        if (! is_array($map)) {
            return [];
        }

        $overrides = [];

        foreach (['email', 'first_name', 'last_name', 'groups'] as $field) {
            $names = $this->names($map[$field] ?? null);

            if ($names !== null) {
                $overrides[$field] = $names;
            }
        }

        return $overrides;
    }

    /**
     * @return list<string>|null
     */
    private function names(mixed $value): ?array
    {
        if (is_string($value) && $value !== '') {
            return [$value];
        }

        if (! is_array($value)) {
            return null;
        }

        $names = [];

        foreach ($value as $item) {
            if (is_string($item) && $item !== '') {
                $names[] = $item;
            }
        }

        return $names === [] ? null : $names;
    }

    /**
     * @param  array<array-key, mixed>  $attributes
     * @param  list<string>  $names
     */
    private function first(array $attributes, array $names): ?string
    {
        foreach ($this->many($attributes, $names) as $value) {
            return $value;
        }

        return null;
    }

    /**
     * @param  array<array-key, mixed>  $attributes
     * @param  list<string>  $names
     * @return list<string>
     */
    private function many(array $attributes, array $names): array
    {
        $values = [];

        foreach ($names as $name) {
            if (! array_key_exists($name, $attributes)) {
                continue;
            }

            foreach ($this->strings($attributes[$name]) as $value) {
                $values[] = $value;
            }
        }

        return array_values(array_unique($values));
    }

    /**
     * @return list<string>
     */
    private function strings(mixed $value): array
    {
        if (is_string($value)) {
            $value = trim($value);

            return $value === '' ? [] : [$value];
        }

        if (! is_array($value)) {
            return [];
        }

        $strings = [];

        foreach ($value as $item) {
            if (! is_string($item)) {
                continue;
            }

            $item = trim($item);

            if ($item !== '') {
                $strings[] = $item;
            }
        }

        return $strings;
    }
}
