<?php

declare(strict_types=1);

namespace Gatekeep\Tests\Support;

use Gatekeep\Contracts\UserProvisioner;
use Gatekeep\Models\SsoConnection;
use Gatekeep\Tests\Fixtures\User;
use Gatekeep\ValueObjects\SsoUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

final class StaticProvisioner implements UserProvisioner
{
    public function provision(SsoConnection $connection, SsoUser $user): Authenticatable
    {
        return User::query()->create([
            'name' => 'Custom Provisioner',
            'email' => 'provisioned-by-custom@acme.com',
            'password' => Hash::make(Str::random(32)),
        ]);
    }
}
