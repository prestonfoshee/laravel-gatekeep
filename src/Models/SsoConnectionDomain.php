<?php

declare(strict_types=1);

namespace Gatekeep\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * Unique domain lookup row for an SSO connection.
 *
 * @property string $domain
 * @property string $sso_connection_id
 */
final class SsoConnectionDomain extends Model
{
    public $incrementing = false;

    public $timestamps = false;

    protected $table = 'sso_connection_domains';

    protected $primaryKey = 'domain';

    protected $keyType = 'string';

    protected $fillable = [
        'domain',
        'sso_connection_id',
    ];

    /**
     * @return BelongsTo<SsoConnection, $this>
     */
    public function connection(): BelongsTo
    {
        return $this->belongsTo(SsoConnection::class, 'sso_connection_id');
    }
}
