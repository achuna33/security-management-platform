<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Heartbeat;

final class HeartbeatClient
{
    private int $failsStreak = 0;
    private int $failsTotal = 0;
    private int $lastOkEpochMs = 0;

    public function __construct(
        private string $serverUrl,
        private string $token,
        private int $intervalSeconds,
        private int $port,
        private string $bootId,
        private string $hostname,
        private string $instanceSecret = '',
    ) {
    }

    public static function fromEnv(): self
    {
        $url = trim((string) (getenv('ENGINE_HEARTBEAT_SERVER_URL') ?: ''));
        $token = (string) (getenv('ENGINE_HEARTBEAT_TOKEN') ?: '');
        $interval = (int) (getenv('ENGINE_HEARTBEAT_INTERVAL_SECONDS') ?: 15);
        $port = (int) (getenv('PHP_WORKER_PORT') ?: 18087);
        // 安装命令接入的实例密钥（ADR-8）：服务端绑定后必须随心跳携带
        $secret = trim((string) (getenv('ENGINE_HEARTBEAT_INSTANCE_SECRET') ?: ''));
        $hostname = gethostname() ?: 'php-analysis-worker';
        return new self($url, $token, max(5, $interval), $port, bin2hex(random_bytes(8)), $hostname, $secret);
    }

    public function serverUrl(): string
    {
        return $this->serverUrl;
    }

    public function intervalSeconds(): int
    {
        return $this->intervalSeconds;
    }

    public function failsStreak(): int
    {
        return $this->failsStreak;
    }

    /** 累计口径（存活监控盲区修复）：随 payload.meta 上报，服务端可见通道抖动。 */
    private function recordOutcome(bool $ok): void
    {
        if ($ok) {
            $this->failsStreak = 0;
            $this->lastOkEpochMs = (int) (microtime(true) * 1000);
            return;
        }
        $this->failsStreak++;
        $this->failsTotal++;
        if ($this->failsStreak === 1 || $this->failsStreak % 10 === 0) {
            $lastOk = $this->lastOkEpochMs === 0
                ? 'never'
                : (int) ((microtime(true) * 1000 - $this->lastOkEpochMs) / 1000) . 's ago';
            fwrite(STDERR, "engine heartbeat failed (streak={$this->failsStreak} total={$this->failsTotal} lastOk={$lastOk})
");
        }
    }

    /** @return array<string, mixed> */
    public function buildPayload(bool $shuttingDown = false): array
    {
        return [
            'engineCode' => 'PHP_SAST',
            'instanceKey' => $this->hostname . ':' . $this->port,
            'bootId' => $this->bootId,
            'hostname' => $this->hostname,
            'port' => $this->port,
            'engineVersion' => 'php-analysis-worker',
            'contractVersion' => 'worker-v2',
            'advertisedUrl' => 'http://' . $this->hostname . ':' . $this->port,
            'maxConcurrency' => 1,
            'activeRuns' => 0,
            'queueDepth' => 0,
            'shuttingDown' => $shuttingDown,
            'meta' => [
                'hbFailsStreak' => $this->failsStreak,
                'hbFailsTotal' => $this->failsTotal,
                'hbLastOkEpochMs' => $this->lastOkEpochMs,
            ],
        ];
    }

    public function sendOnce(bool $shuttingDown = false): bool
    {
        if ($this->serverUrl === '') {
            return false;
        }
        $url = rtrim($this->serverUrl, '/') . '/internal/engine-heartbeat';
        $body = json_encode($this->buildPayload($shuttingDown), JSON_UNESCAPED_SLASHES);
        $headers = [
            'Content-Type: application/json',
            'Content-Length: ' . strlen((string) $body),
        ];
        if ($this->token !== '') {
            $headers[] = 'X-Heartbeat-Token: ' . $this->token;
        }
        if ($this->instanceSecret !== '') {
            $headers[] = 'X-Heartbeat-Instance-Secret: ' . $this->instanceSecret;
        }
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => implode("\r\n", $headers),
                'content' => $body,
                'timeout' => 5,
                'ignore_errors' => true,
            ],
        ]);
        $result = @file_get_contents($url, false, $ctx);
        $statusLine = $http_response_header[0] ?? '';
        if (is_string($result) && preg_match('#HTTP/\S+\s+2\d\d#', $statusLine) === 1) {
            $this->recordOutcome(true);
            return true;
        }
        $ok = is_string($result) && str_contains((string) $result, '"accepted":true');
        $this->recordOutcome($ok);
        return $ok;
    }
}
