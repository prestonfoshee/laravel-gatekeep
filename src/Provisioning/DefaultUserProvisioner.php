<?php

declare(strict_types=1);

namespace Gatekeep\Provisioning;

use Gatekeep\Contracts\UserProvisioner;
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
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Event;
use InvalidArgumentException;

final class DefaultUserProvisioner implements UserProvisioner
{
    public function __construct(private readonly Gatekeep $gatekeep) {}

    public function provision(SsoConnection $connection, SsoUser $user): Authenticatable
    {
        $identity = SsoIdentity::query()
            ->where('sso_connection_id', $connection->id)
            ->where('subject', $user->id)
            ->first();

        if ($identity !== null) {
            $account = $identity->user;

            if (! $account instanceof Model || ! $account instanceof Authenticatable) {
                throw new ProvisioningDenied;
            }

            $this->touch($identity);
            $this->updateExisting($connection, $user, $account);
            $this->gatekeep->applyGroupMapping($user->groups, $account, $connection);

            return $account;
        }

        $linked = $this->findLinkableUser($connection, $user->email);

        if ($linked !== null) {
            $this->link($connection, $user->id, $linked);
            $this->updateExisting($connection, $user, $linked);
            $this->gatekeep->applyGroupMapping($user->groups, $linked, $connection);

            return $linked;
        }

        if (! $this->mayCreate($connection, $user->email)) {
            throw new ProvisioningDenied;
        }

        $created = $this->create($user);
        $this->link($connection, $user->id, $created);
        Event::dispatch(new SsoUserProvisioned($connection->id, $user->id));
        $this->gatekeep->applyGroupMapping($user->groups, $created, $connection);

        return $created;
    }

    private function updateExisting(SsoConnection $connection, SsoUser $user, Model&Authenticatable $account): void
    {
        if (! $this->flag($connection, 'update_on_login', 'gatekeep.provisioning.update_on_login')) {
            return;
        }

        if (! $this->writeNames($account, $user)) {
            return;
        }

        Event::dispatch(new SsoUserUpdated($connection->id, $user->id));
    }

    private function findLinkableUser(SsoConnection $connection, string $email): (Model&Authenticatable)|null
    {
        if (! $this->emailMayLink($connection, $email)) {
            return null;
        }

        $account = $this->userClass()::query()->where('email', $email)->first();

        if (! $account instanceof Authenticatable) {
            return null;
        }

        return $account;
    }

    private function create(SsoUser $user): Model&Authenticatable
    {
        $account = $this->userClass()::query()->create([
            'email' => $user->email,
            'first_name' => $user->firstName,
            'last_name' => $user->lastName,
        ]);

        if (! $account instanceof Authenticatable) {
            throw new ProvisioningDenied;
        }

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

    private function writeNames(Model $account, SsoUser $user): bool
    {
        $changes = [];

        if ($user->firstName !== null) {
            $changes['first_name'] = $user->firstName;
        }

        if ($user->lastName !== null) {
            $changes['last_name'] = $user->lastName;
        }

        if ($changes === []) {
            return false;
        }

        $account->forceFill($changes);
        $account->save();

        return true;
    }

    private function emailMayLink(SsoConnection $connection, string $email): bool
    {
        $domain = DomainNormalizer::fromEmail($email);

        if ($domain === null || ! in_array($domain, $connection->domains, true)) {
            return false;
        }

        $allowed = $this->allowedDomains($connection);

        return $allowed === null || in_array($domain, $allowed, true);
    }

    private function mayCreate(SsoConnection $connection, string $email): bool
    {
        if (! $this->flag($connection, 'jit', 'gatekeep.provisioning.jit')) {
            return false;
        }

        $allowed = $this->allowedDomains($connection);

        if ($allowed === null) {
            return true;
        }

        $domain = DomainNormalizer::fromEmail($email);

        return $domain !== null && in_array($domain, $allowed, true);
    }

    /**
     * @return list<string>|null
     */
    private function allowedDomains(SsoConnection $connection): ?array
    {
        $provisioning = $connection->provisioning;

        if (! is_array($provisioning) || ! array_key_exists('allowed_domains', $provisioning)) {
            return null;
        }

        $domains = $provisioning['allowed_domains'];

        if (! is_array($domains)) {
            return [];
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
