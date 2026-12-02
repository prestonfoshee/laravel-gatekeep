<?php

declare(strict_types=1);

namespace Gatekeep\Concerns;

use Gatekeep\Models\SsoIdentity;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphMany;

/**
 * @mixin Model
 */
trait HasSsoIdentities
{
    /**
     * @return MorphMany<SsoIdentity, $this>
     */
    public function ssoIdentities(): MorphMany
    {
        return $this->morphMany(SsoIdentity::class, 'user');
    }
}
