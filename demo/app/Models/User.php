<?php

namespace App\Models;

// use Illuminate\Contracts\Auth\MustVerifyEmail;
use Database\Factories\UserFactory;
use Gatekeep\Concerns\HasSsoIdentities;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;

class User extends Authenticatable
{
    /** @use HasFactory<UserFactory> */
    use HasFactory, HasSsoIdentities, Notifiable;

    /**
     * The attributes that are mass assignable.
     *
     * @var list<string>
     */
    protected $fillable = [
        'name',
        'first_name',
        'last_name',
        'email',
        'password',
    ];

    /**
     * The attributes that should be hidden for serialization.
     *
     * @var list<string>
     */
    protected $hidden = [
        'password',
        'remember_token',
    ];

    protected static function booted(): void
    {
        static::saving(function (User $user): void {
            if (! $user->isDirty('first_name') && ! $user->isDirty('last_name')) {
                return;
            }

            $parts = [];

            foreach ([$user->first_name, $user->last_name] as $part) {
                if (is_string($part) && $part !== '') {
                    $parts[] = $part;
                }
            }

            $name = trim(implode(' ', $parts));

            if ($name === '' && is_string($user->email)) {
                $name = $user->email;
            }

            if ($name !== '') {
                $user->name = $name;
            }
        });
    }

    /**
     * Get the attributes that should be cast.
     *
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'password' => 'hashed',
        ];
    }
}
