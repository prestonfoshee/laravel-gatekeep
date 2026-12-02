<?php

declare(strict_types=1);

namespace Gatekeep\Tests\Support;

use Gatekeep\Contracts\UserProvisioner;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Tests\Fixtures\User;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Contracts\Auth\Authenticatable;

final class StaticProvisioner implements UserProvisioner
{
    public function provision(SsoConnection $connection, SsoUser $user): Authenticatable
    {
        return User::query()->create([
            'email' => 'provisioned-by-custom@acme.com',
            'first_name' => 'Custom',
            'last_name' => 'Provisioner',
        ]);
    }
}
