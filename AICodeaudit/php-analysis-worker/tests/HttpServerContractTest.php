<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\Server\RunStore;
use AICodeaudit\PhpAnalysisWorker\Server\ServerRouter;
use PHPUnit\Framework\TestCase;

/**
 * worker-v1 HTTP 契约测试：路由单测（capabilities/analysis-runs/错误契约）
 * + `php -S bin/php-server` 端到端（docker composer:2 承载）。
 */
final class HttpServerContractTest extends TestCase
{
    /** @return array{0: int, 1: array<string, mixed>} */
    private function route(string $method, string $path, ?array $body, ?RunStore $store = null): array
    {
        $router = new ServerRouter(
            new \AICodeaudit\PhpAnalysisWorker\AnalysisPipeline(),
            $store ?? new RunStore(sys_get_temp_dir() . '/aicodeaudit-php-worker-runs-test-' . uniqid('', true)),
        );
        return $router->handle($method, $path, $body);
    }

    // ------------------------------------------------------------ 路由单测

    public function testCapabilitiesContract(): void
    {
        [$status, $body] = $this->route('GET', '/worker/v1/capabilities', null);
        self::assertSame(200, $status);
        self::assertSame('worker-v1', $body['contractVersion']);
        self::assertSame('PHP_SAST', $body['engine']);
        self::assertSame('php', $body['language']);
        self::assertSame('analysis.runs', $body['capabilities'][0]['id']);
        self::assertFalse($body['capabilities'][0]['sync']);
    }

    public function testSubmitValidatesArtifactPathRequired(): void
    {
        [$status, $body] = $this->route('POST', '/worker/v1/analysis-runs',
            ['engine' => 'PHP_SAST', 'analysisRunId' => 'r-1']);
        self::assertSame(400, $status);
        self::assertFalse($body['success']);
        self::assertSame('VALIDATION_FAILED', $body['errorCode']);
        self::assertTrue($body['retryable'] === false);
        self::assertArrayHasKey('requestId', $body);
    }

    public function testSubmitRunsWithPlatformAnalysisRequestShape(): void
    {
        // 平台 AnalysisRequest 形态：analysisRunId/engine/artifactPath 必填
        $store = new RunStore(sys_get_temp_dir() . '/aicodeaudit-php-worker-runs-test-' . uniqid('', true));
        $router = new ServerRouter(new \AICodeaudit\PhpAnalysisWorker\AnalysisPipeline(), $store);

        [$status, $handle] = $router->handle('POST', '/worker/v1/analysis-runs', [
            'analysisRunId' => 'contract-run-1',
            'engine' => 'PHP_SAST',
            'artifactPath' => __DIR__ . '/fixtures/laravel-demo',
        ]);
        self::assertSame(200, $status);
        self::assertSame('contract-run-1', $handle['analysisRunId']);
        self::assertSame('COMPLETED', $handle['state']);
        self::assertSame('PHP_SAST', $handle['effectiveEngine']);

        [$status2, $result] = $router->handle('GET', '/worker/v1/analysis-runs/contract-run-1/result', null);
        self::assertSame(200, $status2);
        self::assertSame('php-facts-v1', $result['facts']['schemaVersion']);
        self::assertNotEmpty($result['facts']['findings']);
    }

    public function testStatusAndUnknownRun(): void
    {
        [$status, $body] = $this->route('GET', '/worker/v1/analysis-runs/no-such-run', null);
        self::assertSame(404, $status);
        self::assertSame('NOT_FOUND', $body['errorCode']);
        self::assertFalse($body['success']);
    }

    public function testResultNotReadyConflictOnRunningRun(): void
    {
        $store = new RunStore(sys_get_temp_dir() . '/aicodeaudit-php-worker-runs-test-' . uniqid('', true));
        $store->create('still-running');
        [$status, $body] = (new ServerRouter(new \AICodeaudit\PhpAnalysisWorker\AnalysisPipeline(), $store))
            ->handle('GET', '/worker/v1/analysis-runs/still-running/result', null);
        self::assertSame(409, $status);
        self::assertSame('WORKER_RESULT_NOT_READY', $body['errorCode']);
    }

    public function testMethodNotAllowedAndUnknownPath(): void
    {
        [$status, $body] = $this->route('POST', '/worker/v1/capabilities', []);
        self::assertSame(405, $status);
        self::assertSame('METHOD_NOT_ALLOWED', $body['errorCode']);

        [$status2, $body2] = $this->route('GET', '/worker/v1/unknown', null);
        self::assertSame(404, $status2);
        self::assertSame('NOT_FOUND', $body2['errorCode']);
    }

    public function testRunIdTraversalGuard(): void
    {
        [$status, $body] = $this->route('GET', '/worker/v1/analysis-runs/..%2Fetc%2Fpasswd', null);
        self::assertSame(400, $status);
        self::assertSame('VALIDATION_FAILED', $body['errorCode']);
    }

    // ------------------------------------------------------------ php -S 端到端

    public function testEndToEndOverBuiltInServer(): void
    {
        $port = 18100 + random_int(0, 400);
        $routerScript = dirname(__DIR__) . '/bin/php-server';
        $cmd = sprintf('%s -S 127.0.0.1:%d %s 2>/dev/null',
            escapeshellarg(PHP_BINARY), $port, escapeshellarg($routerScript));
        $proc = proc_open($cmd, [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ], $pipes);
        self::assertIsResource($proc, 'php -S 启动失败');
        try {
            $this->waitReady("127.0.0.1", $port, 50);

            $caps = $this->httpJson('GET', "http://127.0.0.1:{$port}/worker/v1/capabilities");
            self::assertSame('worker-v1', $caps['body']['contractVersion']);

            $submit = $this->httpJson('POST', "http://127.0.0.1:{$port}/worker/v1/analysis-runs", [
                'analysisRunId' => 'e2e-run-' . $port,
                'engine' => 'PHP_SAST',
                'artifactPath' => __DIR__ . '/fixtures/vanilla/sql-injection',
            ]);
            self::assertSame(200, $submit['status']);
            self::assertSame('COMPLETED', $submit['body']['state']);

            $status = $this->httpJson('GET', "http://127.0.0.1:{$port}/worker/v1/analysis-runs/e2e-run-{$port}");
            self::assertSame('COMPLETED', $status['body']['state']);
            self::assertSame(100, $status['body']['progressPercent']);

            $result = $this->httpJson('GET',
                "http://127.0.0.1:{$port}/worker/v1/analysis-runs/e2e-run-{$port}/result");
            self::assertSame(200, $result['status']);
            self::assertSame('php-facts-v1', $result['body']['facts']['schemaVersion']);
            self::assertNotEmpty($result['body']['facts']['findings']);

            $missing = $this->httpJson('GET', "http://127.0.0.1:{$port}/worker/v1/analysis-runs/ghost");
            self::assertSame(404, $missing['status']);
            self::assertSame('NOT_FOUND', $missing['body']['errorCode']);
        } finally {
            proc_terminate($proc);
            proc_close($proc);
        }
    }

    private function waitReady(string $host, int $port, int $tries): void
    {
        for ($i = 0; $i < $tries; $i++) {
            $sock = @fsockopen($host, $port, $errno, $errstr, 0.2);
            if (is_resource($sock)) {
                fclose($sock);
                return;
            }
            usleep(100_000);
        }
        self::fail("php -S 未在 {$host}:{$port} 就绪");
    }

    /** @return array{status: int, body: array<string, mixed>} */
    private function httpJson(string $method, string $url, ?array $body = null): array
    {
        $context = stream_context_create(['http' => [
            'method' => $method,
            'ignore_errors' => true,
            'timeout' => 60,
            'header' => "Content-Type: application/json\r\n",
            'content' => $body === null ? '' : json_encode($body, JSON_UNESCAPED_SLASHES),
        ]]);
        $raw = file_get_contents($url, false, $context);
        self::assertNotFalse($raw, "HTTP {$method} {$url} 无响应");
        $statusLine = $http_response_header[0] ?? '';
        self::assertMatchesRegularExpression('/\d{3}/', $statusLine);
        preg_match('/(\d{3})/', $statusLine, $m);
        return ['status' => (int) $m[1], 'body' => json_decode($raw, true)];
    }

    public function testShutdownHookFailsStuckRunningRunOnly(): void
    {
        // OOM Fatal 等进程级终止兜底：滞留 RUNNING → FAILED；终态幂等跳过
        $dir = sys_get_temp_dir() . '/php-runstore-' . uniqid('', true);
        $store = new \AICodeaudit\PhpAnalysisWorker\Server\RunStore($dir);
        $store->create('stuck', ['artifactPath' => '/data/x']);
        $store->create('done', ['artifactPath' => '/data/x']);
        $store->complete('done', ['schemaVersion' => 'php-facts-v1']);

        self::assertTrue(ServerRouter::failIfRunning($store, 'stuck'));
        self::assertSame('FAILED', $store->read('stuck')['state']);
        self::assertStringContainsString('异常终止', (string) $store->read('stuck')['message']);

        // 终态（COMPLETED）与不存在的 run 均不改写
        self::assertFalse(ServerRouter::failIfRunning($store, 'done'));
        self::assertSame('COMPLETED', $store->read('done')['state']);
        self::assertFalse(ServerRouter::failIfRunning($store, 'ghost'));
    }
}
