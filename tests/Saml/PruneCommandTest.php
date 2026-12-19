<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Gatekeep\Models\LoginAttempt;
use Gatekeep\Models\ReplayCache;
use Gatekeep\Replay\DatabaseReplayGuard;
use Gatekeep\Support\ReplayCacheKey;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;

afterEach(function (): void {
    CarbonImmutable::setTestNow();
});

it('deletes expired replay cache rows and old login attempts', function () {
    $now = CarbonImmutable::parse('2026-06-01 12:00:00');
    CarbonImmutable::setTestNow($now);

    $connection = ssoConnection();

    ReplayCache::query()->create([
        'key' => hash('sha256', 'expired'),
        'expires_at' => $now->subMinute(),
    ]);
    ReplayCache::query()->create([
        'key' => hash('sha256', 'fresh'),
        'expires_at' => $now->addHour(),
    ]);

    $oldAttempt = LoginAttempt::query()->create([
        'sso_connection_id' => $connection->id,
        'status' => 'succeeded',
        'ip' => '203.0.113.10',
    ]);
    DB::table('sso_login_attempts')
        ->where('id', $oldAttempt->id)
        ->update(['created_at' => $now->subDays(90)->subSecond()]);

    $boundaryAttempt = LoginAttempt::query()->create([
        'sso_connection_id' => $connection->id,
        'status' => 'succeeded',
        'ip' => '203.0.113.11',
    ]);
    DB::table('sso_login_attempts')
        ->where('id', $boundaryAttempt->id)
        ->update(['created_at' => $now->subDays(90)]);

    $recentAttempt = LoginAttempt::query()->create([
        'sso_connection_id' => $connection->id,
        'status' => 'failed',
        'error_code' => 'signature_invalid',
        'ip' => '203.0.113.12',
    ]);
    DB::table('sso_login_attempts')
        ->where('id', $recentAttempt->id)
        ->update(['created_at' => $now->subDays(10)]);

    $this->artisan('gatekeep:prune')
        ->expectsOutputToContain('Pruned 1 expired replay-cache entries.')
        ->expectsOutputToContain('Pruned 1 old login-attempt entries.')
        ->assertSuccessful();

    expect(ReplayCache::query()->pluck('key')->all())->toBe([hash('sha256', 'fresh')])
        ->and(LoginAttempt::query()->orderBy('id')->pluck('id')->all())->toBe([
            $boundaryAttempt->id,
            $recentAttempt->id,
        ]);
});

it('respects custom audit retention_days when pruning login attempts', function () {
    $now = CarbonImmutable::parse('2026-06-01 12:00:00');
    CarbonImmutable::setTestNow($now);
    config()->set('gatekeep.audit.retention_days', 30);

    $stale = LoginAttempt::query()->create(['status' => 'succeeded']);
    DB::table('sso_login_attempts')
        ->where('id', $stale->id)
        ->update(['created_at' => $now->subDays(31)]);

    $kept = LoginAttempt::query()->create(['status' => 'succeeded']);
    DB::table('sso_login_attempts')
        ->where('id', $kept->id)
        ->update(['created_at' => $now->subDays(29)]);

    $this->artisan('gatekeep:prune')
        ->expectsOutputToContain('Pruned 0 expired replay-cache entries.')
        ->expectsOutputToContain('Pruned 1 old login-attempt entries.')
        ->assertSuccessful();

    expect(LoginAttempt::query()->pluck('id')->all())->toBe([$kept->id]);
});

it('skips login attempt pruning when retention_days is null or non-positive', function (mixed $retentionDays) {
    $now = CarbonImmutable::parse('2026-06-01 12:00:00');
    CarbonImmutable::setTestNow($now);
    config()->set('gatekeep.audit.retention_days', $retentionDays);

    ReplayCache::query()->create([
        'key' => hash('sha256', 'expired'),
        'expires_at' => $now->subMinute(),
    ]);

    $ancient = LoginAttempt::query()->create(['status' => 'succeeded']);
    DB::table('sso_login_attempts')
        ->where('id', $ancient->id)
        ->update(['created_at' => $now->subYears(3)]);

    $this->artisan('gatekeep:prune')
        ->expectsOutputToContain('Pruned 1 expired replay-cache entries.')
        ->doesntExpectOutputToContain('old login-attempt entries')
        ->assertSuccessful();

    expect(ReplayCache::query()->count())->toBe(0)
        ->and(LoginAttempt::query()->pluck('id')->all())->toBe([$ancient->id]);
})->with([
    'null' => null,
    'zero' => 0,
    'negative' => -7,
]);

it('prunes expired replay cache rows and old login attempts across multiple chunks', function () {
    $now = CarbonImmutable::parse('2026-06-01 12:00:00');
    CarbonImmutable::setTestNow($now);

    $expiredTimestamp = $now->subMinute()->toDateTimeString();
    $oldTimestamp = $now->subDays(120)->toDateTimeString();

    $replayBatch = [];
    $attemptBatch = [];

    for ($i = 1; $i <= 550; $i++) {
        $replayBatch[] = [
            'key' => hash('sha256', 'expired-'.$i),
            'expires_at' => $expiredTimestamp,
        ];
        $attemptBatch[] = [
            'status' => 'succeeded',
            'created_at' => $oldTimestamp,
            'updated_at' => $oldTimestamp,
        ];
    }

    foreach (array_chunk($replayBatch, 200) as $chunk) {
        DB::table('sso_replay_cache')->insert($chunk);
    }

    foreach (array_chunk($attemptBatch, 200) as $chunk) {
        DB::table('sso_login_attempts')->insert($chunk);
    }

    ReplayCache::query()->create([
        'key' => hash('sha256', 'keep'),
        'expires_at' => $now->addHour(),
    ]);

    $recent = LoginAttempt::query()->create(['status' => 'succeeded']);
    DB::table('sso_login_attempts')
        ->where('id', $recent->id)
        ->update(['created_at' => $now->subDay()]);

    $this->artisan('gatekeep:prune')
        ->expectsOutputToContain('Pruned 550 expired replay-cache entries.')
        ->expectsOutputToContain('Pruned 550 old login-attempt entries.')
        ->assertSuccessful();

    expect(ReplayCache::query()->pluck('key')->all())->toBe([hash('sha256', 'keep')])
        ->and(LoginAttempt::query()->pluck('id')->all())->toBe([$recent->id]);
});

it('does not delete a replay cache key reclaimed between chunk selection and deletion', function () {
    $now = CarbonImmutable::parse('2026-06-01 12:00:00');
    CarbonImmutable::setTestNow($now);

    $reclaimedKey = ReplayCacheKey::make('connection', 'reclaimed');
    $expiredKey = ReplayCacheKey::make('connection', 'expired');

    ReplayCache::query()->create([
        'key' => $reclaimedKey,
        'expires_at' => $now->subMinute(),
    ]);
    ReplayCache::query()->create([
        'key' => $expiredKey,
        'expires_at' => $now->subMinute(),
    ]);

    $guard = new DatabaseReplayGuard;
    $triggered = false;
    $reclaimed = false;

    DB::listen(function (QueryExecuted $query) use (&$triggered, &$reclaimed, $guard, $now): void {
        if ($triggered) {
            return;
        }

        $sql = strtolower($query->sql);

        if (str_contains($sql, 'select') && str_contains($sql, 'sso_replay_cache') && str_contains($sql, 'limit')) {
            $triggered = true;
            $reclaimed = $guard->claim('connection', 'reclaimed', $now->addHour());
        }
    });

    $this->artisan('gatekeep:prune')
        ->expectsOutputToContain('Pruned 1 expired replay-cache entries.')
        ->assertSuccessful();

    expect($reclaimed)->toBeTrue()
        ->and(ReplayCache::query()->pluck('key')->all())->toBe([$reclaimedKey])
        ->and($guard->claim('connection', 'reclaimed', $now->addHour()))->toBeFalse();
});

it('schedules the prune command hourly', function () {
    $commands = collect(app(Schedule::class)->events())
        ->map(fn (object $event): string => property_exists($event, 'command') && is_string($event->command) ? $event->command : '')
        ->implode(' ');

    expect($commands)->toContain('gatekeep:prune');
});
