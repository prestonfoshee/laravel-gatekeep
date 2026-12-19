<?php

declare(strict_types=1);

namespace Gatekeep\Console;

use Carbon\CarbonImmutable;
use Gatekeep\Models\LoginAttempt;
use Gatekeep\Models\ReplayCache;
use Illuminate\Console\Command;

final class PruneReplayCacheCommand extends Command
{
    private const CHUNK_SIZE = 500;

    protected $signature = 'gatekeep:prune';

    protected $description = 'Delete expired SSO replay-cache rows and old login-attempt audit entries.';

    public function handle(): int
    {
        $now = CarbonImmutable::now();
        $replayDeleted = $this->pruneReplayCache($now);

        $this->info('Pruned '.$replayDeleted.' expired replay-cache entries.');

        $retentionDays = $this->retentionDays();

        if ($retentionDays !== null) {
            $attemptsDeleted = $this->pruneLoginAttempts($now->subDays($retentionDays));
            $this->info('Pruned '.$attemptsDeleted.' old login-attempt entries.');
        }

        return self::SUCCESS;
    }

    private function pruneReplayCache(CarbonImmutable $now): int
    {
        $deleted = 0;

        while (true) {
            $keys = ReplayCache::query()
                ->where('expires_at', '<=', $now)
                ->limit(self::CHUNK_SIZE)
                ->pluck('key')
                ->all();

            if ($keys === []) {
                break;
            }

            $count = ReplayCache::query()
                ->whereIn('key', $keys)
                ->where('expires_at', '<=', $now)
                ->delete();

            $deleted += is_int($count) ? $count : 0;
        }

        return $deleted;
    }

    private function pruneLoginAttempts(CarbonImmutable $cutoff): int
    {
        $deleted = 0;

        while (true) {
            $ids = LoginAttempt::query()
                ->where('created_at', '<', $cutoff)
                ->limit(self::CHUNK_SIZE)
                ->pluck('id')
                ->all();

            if ($ids === []) {
                break;
            }

            $count = LoginAttempt::query()
                ->whereIn('id', $ids)
                ->delete();

            $deleted += is_int($count) ? $count : 0;
        }

        return $deleted;
    }

    private function retentionDays(): ?int
    {
        $configured = config('gatekeep.audit.retention_days', 90);

        if ($configured === null || ! is_numeric($configured)) {
            return null;
        }

        $days = (int) $configured;

        return $days > 0 ? $days : null;
    }
}
