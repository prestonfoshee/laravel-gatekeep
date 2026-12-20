<?php

declare(strict_types=1);

namespace Gatekeep\Provisioning;

use Gatekeep\Contracts\UserProvisioner;
use Gatekeep\Enums\Protocol;
use Gatekeep\Events\SsoUserProvisioned;
use Gatekeep\Events\SsoUserUpdated;
use Gatekeep\Exceptions\ProvisioningDenied;
use Gatekeep\Gatekeep;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Models\SsoIdentity;
use Gatekeep\Support\DomainNormalizer;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use InvalidArgumentException;

final class DefaultUserProvisioner implements UserProvisioner
{
    public function __construct(private readonly Gatekeep $gatekeep) {}

    public function provision(SsoConnection $connection, SsoUser $user): Authenticatable
    {
        $identity = $this->findIdentity($connection, $user->id);

        if ($identity !== null) {
            return $this->loginExistingIdentity($connection, $user, $identity);
        }

        if (! $this->emailDomainAllowed($connection, $user->email)) {
            throw new ProvisioningDenied;
        }

        $existing = $this->findExistingUser($connection, $user);

        if ($existing !== null) {
            if (! $this->isEmailVerified($connection, $user)) {
                throw new ProvisioningDenied;
            }

            try {
                SsoIdentity::query()->getConnection()->transaction(function () use ($connection, $user, $existing): void {
                    $this->link($connection, $user->id, $existing);
                });
            } catch (UniqueConstraintViolationException) {
                return $this->recoverFromUniqueViolation($connection, $user);
            }

            $this->updateExisting($connection, $user, $existing);
            $this->gatekeep->applyGroupMapping($user->groups, $existing, $connection);

            return $existing;
        }

        if (! $this->flag($connection, 'jit', 'gatekeep.provisioning.jit')) {
            throw new ProvisioningDenied;
        }

        try {
            $created = SsoIdentity::query()->getConnection()->transaction(function () use ($connection, $user): Model&Authenticatable {
                $account = $this->create($connection, $user);
                $this->link($connection, $user->id, $account);

                return $account;
            });
        } catch (UniqueConstraintViolationException) {
            return $this->recoverFromUniqueViolation($connection, $user);
        }

        Event::dispatch(new SsoUserProvisioned($connection->id, $user->id));
        $this->gatekeep->applyGroupMapping($user->groups, $created, $connection);

        return $created;
    }

    private function findIdentity(SsoConnection $connection, string $subject): ?SsoIdentity
    {
        return SsoIdentity::query()
            ->where('sso_connection_id', $connection->id)
            ->where('subject', $subject)
            ->first();
    }

    private function loginExistingIdentity(
        SsoConnection $connection,
        SsoUser $user,
        SsoIdentity $identity,
    ): Model&Authenticatable {
        $account = $identity->user;

        if (! $account instanceof Model || ! $account instanceof Authenticatable) {
            throw new ProvisioningDenied;
        }

        $this->touch($identity);
        $this->updateExisting($connection, $user, $account);
        $this->gatekeep->applyGroupMapping($user->groups, $account, $connection);

        return $account;
    }

    private function recoverFromUniqueViolation(SsoConnection $connection, SsoUser $user): Model&Authenticatable
    {
        $existing = $this->findIdentity($connection, $user->id);

        if ($existing === null) {
            throw new ProvisioningDenied;
        }

        return $this->loginExistingIdentity($connection, $user, $existing);
    }

    private function updateExisting(SsoConnection $connection, SsoUser $user, Model&Authenticatable $account): void
    {
        if (! $this->flag($connection, 'update_on_login', 'gatekeep.provisioning.update_on_login')) {
            return;
        }

        $updater = $this->gatekeep->userUpdater();
        $updated = $updater !== null
            ? $updater($account, $connection, $user)
            : $this->writeDefaultName($account, $user);

        if (! $updated) {
            return;
        }

        Event::dispatch(new SsoUserUpdated($connection->id, $user->id));
    }

    private function findExistingUser(SsoConnection $connection, SsoUser $user): (Model&Authenticatable)|null
    {
        $finder = $this->gatekeep->userFinder();

        if ($finder !== null) {
            $account = $finder($connection, $user);

            if ($account === null) {
                return null;
            }

            if (! $account instanceof Model) {
                throw new ProvisioningDenied;
            }

            return $account;
        }

        $query = $this->userClass()::query();
        $account = (clone $query)->where('email', $user->email)->first()
            ?? $query->whereRaw('LOWER(email) = ?', [Str::lower($user->email)])->first();

        if (! $account instanceof Authenticatable) {
            return null;
        }

        return $account;
    }

    private function create(SsoConnection $connection, SsoUser $user): Model&Authenticatable
    {
        $creator = $this->gatekeep->userCreator();

        if ($creator !== null) {
            $account = $creator($connection, $user);

            if (! $account instanceof Model) {
                throw new ProvisioningDenied;
            }

            return $account;
        }

        $class = $this->userClass();
        $account = new $class;

        if (! $account instanceof Authenticatable) {
            throw new ProvisioningDenied;
        }

        $attributes = [
            'name' => $this->nameForCreation($user),
            'email' => $user->email,
            'password' => Hash::make(Str::random(64)),
        ];

        if ($this->isEmailVerified($connection, $user)) {
            $attributes['email_verified_at'] = Carbon::now();
        }

        $account->forceFill($attributes);
        $account->save();

        return $account;
    }

    private function link(SsoConnection $connection, string $subject, Model $user): void
    {
        $identity = new SsoIdentity;
        $identity->sso_connection_id = $connection->id;
        $identity->subject = $subject;
        $key = $user->getKey();

        if (! is_int($key) && ! is_string($key)) {
            throw new ProvisioningDenied;
        }

        $identity->user_type = $user->getMorphClass();
        $identity->user_id = $key;
        $identity->last_login_at = Carbon::now();
        $identity->save();
    }

    private function touch(SsoIdentity $identity): void
    {
        $identity->last_login_at = Carbon::now();
        $identity->save();
    }

    private function writeDefaultName(Model $account, SsoUser $user): bool
    {
        $name = $this->assembledName($user);

        if ($name === null || $account->getAttribute('name') === $name) {
            return false;
        }

        $account->forceFill(['name' => $name]);
        $account->save();

        return true;
    }

    private function assembledName(SsoUser $user): ?string
    {
        $parts = array_filter([
            $user->firstName !== null ? trim($user->firstName) : '',
            $user->lastName !== null ? trim($user->lastName) : '',
        ], static fn (string $part): bool => $part !== '');

        return $parts === [] ? null : Str::substr(implode(' ', $parts), 0, 255);
    }

    private function nameForCreation(SsoUser $user): string
    {
        $name = $this->assembledName($user);

        if ($name !== null) {
            return $name;
        }

        $localPart = trim(Str::before($user->email, '@'));
        $fallback = $localPart !== '' ? $localPart : $user->email;

        return Str::substr($fallback, 0, 255);
    }

    private function isEmailVerified(SsoConnection $connection, SsoUser $user): bool
    {
        return $connection->protocol === Protocol::Saml || $user->emailVerified === true;
    }

    private function emailDomainAllowed(SsoConnection $connection, string $email): bool
    {
        $domain = DomainNormalizer::fromEmail($email);

        if ($domain === null || ! in_array($domain, $connection->domains, true)) {
            return false;
        }

        $allowed = $this->allowedDomains($connection);

        return $allowed === null || in_array($domain, $allowed, true);
    }

    /**
     * @return list<string>|null
     */
    private function allowedDomains(SsoConnection $connection): ?array
    {
        $provisioning = $connection->provisioning;

        if (! is_array($provisioning) || ! array_key_exists('allowed_domains', $provisioning) || $provisioning['allowed_domains'] === null) {
            return null;
        }

        $domains = $provisioning['allowed_domains'];

        if (! is_array($domains)) {
            return [];
        }

        if ($domains === []) {
            return null;
        }

        try {
            return DomainNormalizer::normalizeMany($domains);
        } catch (InvalidArgumentException) {
            return [];
        }
    }

    private function flag(SsoConnection $connection, string $key, string $configKey): bool
    {
        $provisioning = $connection->provisioning;

        if (is_array($provisioning) && array_key_exists($key, $provisioning)) {
            return $provisioning[$key] === true;
        }

        return config($configKey) === true;
    }

    /**
     * @return class-string<Model>
     */
    private function userClass(): string
    {
        $class = config('gatekeep.user_model');

        if (! is_string($class) || ! is_a($class, Model::class, true) || ! is_a($class, Authenticatable::class, true)) {
            throw new ProvisioningDenied;
        }

        return $class;
    }
}
