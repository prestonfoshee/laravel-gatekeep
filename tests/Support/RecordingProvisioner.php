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

final class RecordingProvisioner implements UserProvisioner
{
    public ?SsoConnection $connection = null;

    public ?SsoUser $user = null;

    private int $calls = 0;

    public function provision(SsoConnection $connection, SsoUser $user): Authenticatable
    {
        $this->connection = $connection;
        $this->user = $user;
        $this->calls++;

        $email = User::query()->where('email', $user->email)->exists()
            ? $this->calls.'+'.$user->email
            : $user->email;

        return User::query()->create([
            'name' => $user->email,
            'email' => $email,
            'password' => Hash::make(Str::random(32)),
        ]);
    }
}
