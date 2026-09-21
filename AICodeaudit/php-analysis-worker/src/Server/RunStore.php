<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Server;

/**
 * analysis-runs 文件态存储（php -S 每请求独立隔离，无进程内状态可依赖）。
 * 路径穿越防护：runId 仅允许 [A-Za-z0-9._-]，且不得含路径分隔符。
 */
final class RunStore
{
    private string $dir;

    public function __construct(?string $dir = null)
    {
        $this->dir = $dir ?? (sys_get_temp_dir() . '/aicodeaudit-php-worker-runs');
        if (!is_dir($this->dir)) {
            @mkdir($this->dir, 0775, true);
        }
    }

    public static function isValidRunId(string $runId): bool
    {
        return $runId !== '' && preg_match('/^[A-Za-z0-9._-]+$/', $runId) === 1;
    }

    /** @param array<string, mixed>|null $request */
    public function create(string $runId, ?array $request = null): bool
    {
        if (!self::isValidRunId($runId)) {
            throw new \InvalidArgumentException('invalid runId');
        }
        $file = $this->path($runId);
        $handle = @fopen($file, 'x');
        if ($handle === false) {
            return false;
        }
        $run = [
            'analysisRunId' => $runId,
            'engine' => 'PHP_SAST',
            'state' => 'RUNNING',
            'message' => null,
            'facts' => null,
            'request' => $request,
            'createdAt' => time(),
        ];
        $encoded = json_encode($run, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($encoded === false) {
            fclose($handle);
            @unlink($file);
            throw new \RuntimeException('failed to encode run record');
        }
        fwrite($handle, $encoded);
        fflush($handle);
        fclose($handle);
        return true;
    }

    /** @param array<string, mixed> $facts */
    public function complete(string $runId, array $facts): void
    {
        $this->withRunLock($runId, function () use ($runId, $facts): void {
            $run = $this->read($runId);
            if ($run === null || ($run['state'] ?? '') !== 'RUNNING') {
                return;
            }
            $run['state'] = 'COMPLETED';
            unset($run['pid'], $run['cancelledAt']);
            $run['facts'] = $facts;
            $this->write($runId, $run);
        });
    }

    /**
     * M-P3③ 分片完成态：主 run 文件只存元数据（count），片落独立文件
     * {runId}.shard.{i}.json——避免轮询 status/result 读写放大
     * （10 万行项目 shards 整体 11MB，若随主文件存储，每 0.3s 轮询 decode 全量是增量耗时主因）。
     *
     * @param list<array<string, mixed>> $shards
     */
    public function completeSharded(string $runId, array $shards): void
    {
        $this->withRunLock($runId, function () use ($runId, $shards): void {
            $run = $this->read($runId);
            if ($run === null || ($run['state'] ?? '') !== 'RUNNING') {
                return;
            }
            $run['state'] = 'COMPLETED';
            unset($run['pid'], $run['cancelledAt']);
            unset($run['facts']);
            $run['shardsMeta'] = ['version' => 2, 'count' => count($shards)];
            foreach ($shards as $i => $shard) {
                file_put_contents(
                    $this->shardPath($runId, (int) ($shard['shardIndex'] ?? $i)),
                    json_encode($shard, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
            }
            $this->write($runId, $run);
        });
    }

    /** @return array<string, mixed>|null 单片 facts（不存在返回 null）。 */
    public function readShard(string $runId, int $index): ?array
    {
        if (!self::isValidRunId($runId) || $index < 0) {
            return null;
        }
        $file = $this->shardPath($runId, $index);
        if (!is_file($file)) {
            return null;
        }
        $decoded = json_decode((string) file_get_contents($file), true);
        return is_array($decoded) ? $decoded : null;
    }

    private function shardPath(string $runId, int $index): string
    {
        return $this->dir . '/' . $runId . '.shard.' . $index . '.json';
    }

    public function fail(string $runId, string $message): void
    {
        $this->withRunLock($runId, function () use ($runId, $message): void {
            $run = $this->read($runId);
            if ($run === null || ($run['state'] ?? '') !== 'RUNNING') {
                return;
            }
            $run['state'] = 'FAILED';
            $run['message'] = $message;
            unset($run['pid']);
            $this->write($runId, $run);
        });
    }

    /**
     * 将运行置为 CANCELLED，并尽力终止异步分析子进程。
     * 状态先落盘，子进程即使在竞态中完成也不会覆盖 CANCELLED。
     */
    public function cancel(string $runId, string $message = 'cancelled'): bool
    {
        $pid = 0;
        $changed = (bool) $this->withRunLock($runId, function () use ($runId, $message, &$pid): bool {
            $run = $this->read($runId);
            if ($run === null || ($run['state'] ?? '') !== 'RUNNING') {
                return false;
            }
            $pid = isset($run['pid']) ? (int) $run['pid'] : 0;
            $run['state'] = 'CANCELLED';
            $run['message'] = $message;
            $run['cancelledAt'] = time();
            $this->write($runId, $run);
            return true;
        });
        if (!$changed) {
            return false;
        }
        file_put_contents($this->cancelMarkerPath($runId), (string) time());

        if ($pid > 0 && function_exists('posix_kill')) {
            @posix_kill($pid, defined('SIGTERM') ? SIGTERM : 15);
        } elseif ($pid > 0 && function_exists('exec')) {
            @exec('kill -TERM ' . $pid . ' 2>/dev/null');
        }
        return true;
    }

    public function setPid(string $runId, int $pid): void
    {
        if ($pid <= 0) {
            return;
        }
        $this->withRunLock($runId, function () use ($runId, $pid): void {
            $run = $this->read($runId);
            if ($run === null || ($run['state'] ?? '') !== 'RUNNING') {
                return;
            }
            $run['pid'] = $pid;
            $this->write($runId, $run);
        });
    }

    public function directory(): string
    {
        return $this->dir;
    }

    /** worker 日志通道：每 run 一个日志文件（spawn 子进程 stdout/stderr 重定向于此）。 */
    public function logPath(string $runId): string
    {
        if (!self::isValidRunId($runId)) {
            throw new \InvalidArgumentException('invalid runId');
        }
        return $this->dir . '/' . $runId . '.log';
    }

    public function appendLog(string $runId, string $line): void
    {
        if (!self::isValidRunId($runId)) {
            return;
        }
        $stamped = '[' . date('H:i:s.v') . '] ' . $line;
        @file_put_contents($this->logPath($runId), $stamped . "\n", FILE_APPEND | LOCK_EX);
    }

    /** @return array{0: list<string>, 1: bool} [尾部行, 文件是否存在] */
    public function tailLog(string $runId, int $maxLines): array
    {
        if (!self::isValidRunId($runId)) {
            return [[], false];
        }
        $file = $this->logPath($runId);
        if (!is_file($file)) {
            return [[], false];
        }
        $all = file($file, FILE_IGNORE_NEW_LINES);
        if ($all === false) {
            return [[], false];
        }
        $take = max(1, min($maxLines, count($all)));
        return [array_values(array_slice($all, -$take)), true];
    }

    /** @return array<string, mixed>|null */
    public function read(string $runId): ?array
    {
        if (!self::isValidRunId($runId)) {
            return null;
        }
        $file = $this->dir . '/' . $runId . '.json';
        if (!is_file($file)) {
            return null;
        }
        $decoded = json_decode((string) file_get_contents($file), true);
        return is_array($decoded) ? $decoded : null;
    }

    /** 机会式清理超过 1 小时的 run 记录。 */
    public function purgeExpired(int $ttlSeconds = 3600): void
    {
        $now = time();
        foreach (glob($this->dir . '/*.json') ?: [] as $file) {
            if ($now - (int) filemtime($file) > $ttlSeconds) {
                @unlink($file);
            }
        }
        foreach (glob($this->dir . '/*.shard.*.json') ?: [] as $file) {
            if ($now - (int) filemtime($file) > $ttlSeconds) {
                @unlink($file);
            }
        }
        foreach (glob($this->dir . '/*.cancel') ?: [] as $file) {
            if ($now - (int) filemtime($file) > $ttlSeconds) {
                @unlink($file);
            }
        }
        foreach (glob($this->dir . '/*.log') ?: [] as $file) {
            if ($now - (int) filemtime($file) > $ttlSeconds) {
                @unlink($file);
            }
        }
    }

    /** @param array<string, mixed> $run */
    private function write(string $runId, array $run): void
    {
        if (!self::isValidRunId($runId)) {
            throw new \InvalidArgumentException('invalid runId');
        }
        $file = $this->path($runId);
        $tmp = $file . '.tmp.' . getmypid() . '.' . bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($run, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        rename($tmp, $file);
    }

    private function path(string $runId): string
    {
        return $this->dir . '/' . $runId . '.json';
    }

    private function cancelMarkerPath(string $runId): string
    {
        return $this->dir . '/' . $runId . '.cancel';
    }

    private function withRunLock(string $runId, callable $callback): mixed
    {
        $lock = @fopen($this->dir . '/' . $runId . '.lock', 'c');
        if ($lock === false) {
            throw new \RuntimeException('cannot open run lock');
        }
        flock($lock, LOCK_EX);
        try {
            return $callback();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }
}
