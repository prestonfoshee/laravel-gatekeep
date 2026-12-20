<?php

declare(strict_types=1);

namespace Gatekeep\Tests\Fixtures;

use Gatekeep\Concerns\HasSsoIdentities;
use Illuminate\Foundation\Auth\User as Authenticatable;

final class User extends Authenticatable
{
    use HasSsoIdentities;

    protected $guarded = [];

    /**
     * @var array<string, mixed>
     */
    protected $attributes = [
        'name' => 'Test User',
        'password' => 'test-password',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
        ];
    }
}
