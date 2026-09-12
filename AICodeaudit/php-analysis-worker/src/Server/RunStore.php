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
    public function create(string $runId, ?array $request = null): void
    {
        $this->write($runId, [
            'analysisRunId' => $runId,
            'engine' => 'PHP_SAST',
            'state' => 'RUNNING',
            'message' => null,
            'facts' => null,
            'request' => $request,
            'createdAt' => time(),
        ]);
    }

    /** @param array<string, mixed> $facts */
    public function complete(string $runId, array $facts): void
    {
        $run = $this->read($runId);
        if ($run === null) {
            return;
        }
        $run['state'] = 'COMPLETED';
        $run['facts'] = $facts;
        $this->write($runId, $run);
    }

    public function fail(string $runId, string $message): void
    {
        $run = $this->read($runId);
        if ($run === null) {
            return;
        }
        $run['state'] = 'FAILED';
        $run['message'] = $message;
        $this->write($runId, $run);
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
    }

    /** @param array<string, mixed> $run */
    private function write(string $runId, array $run): void
    {
        if (!self::isValidRunId($runId)) {
            throw new \InvalidArgumentException('invalid runId');
        }
        file_put_contents($this->dir . '/' . $runId . '.json',
            json_encode($run, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }
}
