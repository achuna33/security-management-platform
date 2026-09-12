<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Server;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;

/**
 * worker-v1 HTTP 路由（对齐 contracts/worker-v1/api.md）：
 *
 *   GET  /worker/v1/capabilities              能力发现
 *   POST /worker/v1/analysis-runs             提交 run（body=平台 AnalysisRequest 形态）
 *   GET  /worker/v1/analysis-runs/{id}        轮询状态（AnalysisStatus 形态）
 *   GET  /worker/v1/analysis-runs/{id}/result 取终态结果（facts envelope）
 *   POST /worker/v1/analysis-runs/{id}/cancel 幂等取消
 *
 * 分析在提交请求内同步执行后落 RunStore，终态即时可见；错误统一走
 * worker-v1 error 契约（WorkerError::body）。纯函数式 handle() 便于单测。
 */
final class ServerRouter
{
    private const RUNS_PREFIX = '/worker/v1/analysis-runs';

    public function __construct(
        private AnalysisPipeline $pipeline = new AnalysisPipeline(),
        private RunStore $store = new RunStore(),
    ) {
    }

    /** shutdown 兜底：仅当 run 仍滞留 RUNNING 时落为 FAILED（终态幂等跳过）。 */
    public static function failIfRunning(RunStore $store, string $runId): bool
    {
        $run = $store->read($runId);
        if ($run === null || ($run['state'] ?? '') !== 'RUNNING') {
            return false;
        }
        $store->fail($runId, 'php-analysis-worker 进程异常终止（如内存耗尽/致命错误），run 未完成');
        return true;
    }

    /**
     * @param array<string, mixed>|null $body 已解码 JSON body（POST）
     * @return array{0: int, 1: array<string, mixed>} [httpStatus, payload]
     */
    public function handle(string $method, string $path, ?array $body): array
    {
        try {
            return $this->route($method, $path, $body);
        } catch (\InvalidArgumentException $e) {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED, $e->getMessage())];
        } catch (\Throwable $e) {
            return [500, WorkerError::body(WorkerError::INTERNAL_ERROR,
                'php-analysis-worker internal error: ' . $e->getMessage(), true)];
        }
    }

    /** @return array{0: int, 1: array<string, mixed>} */
    private function route(string $method, string $path, ?array $body): array
    {
        $path = '/' . trim($path, '/');

        if ($path === '/worker/v1/capabilities') {
            if ($method !== 'GET') {
                return [405, WorkerError::body(WorkerError::METHOD_NOT_ALLOWED,
                    'capabilities 仅支持 GET，当前 ' . $method)];
            }
            return [200, $this->capabilities()];
        }

        if (str_starts_with($path, self::RUNS_PREFIX)) {
            $rest = substr($path, strlen(self::RUNS_PREFIX));
            if ($rest === '' || $rest === '/') {
                if ($method !== 'POST') {
                    return [405, WorkerError::body(WorkerError::METHOD_NOT_ALLOWED,
                        'analysis-runs 仅支持 POST，当前 ' . $method)];
                }
                return $this->submit($body);
            }
            $segments = explode('/', trim($rest, '/'));
            $runId = rawurldecode($segments[0]);
            if (!RunStore::isValidRunId($runId)) {
                return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                    '非法 analysisRunId：仅允许 [A-Za-z0-9._-]')];
            }
            if (count($segments) === 1) {
                if ($method !== 'GET') {
                    return [405, WorkerError::body(WorkerError::METHOD_NOT_ALLOWED,
                        'analysis-runs/{id} 仅支持 GET，当前 ' . $method)];
                }
                return $this->status($runId);
            }
            if (count($segments) === 2 && $segments[1] === 'result') {
                if ($method !== 'GET') {
                    return [405, WorkerError::body(WorkerError::METHOD_NOT_ALLOWED,
                        'result 仅支持 GET，当前 ' . $method)];
                }
                return $this->result($runId);
            }
            if (count($segments) === 2 && $segments[1] === 'cancel') {
                if ($method !== 'POST') {
                    return [405, WorkerError::body(WorkerError::METHOD_NOT_ALLOWED,
                        'cancel 仅支持 POST，当前 ' . $method)];
                }
                return $this->cancel($runId);
            }
            return [404, WorkerError::body(WorkerError::NOT_FOUND, '未知路径: ' . $path)];
        }

        return [404, WorkerError::body(WorkerError::NOT_FOUND, '未知路径: ' . $path)];
    }

    /** @return array<string, mixed> */
    private function capabilities(): array
    {
        return [
            'contractVersion' => 'worker-v1',
            'engine' => 'PHP_SAST',
            'language' => 'php',
            'capabilities' => [
                ['id' => 'analysis.runs', 'method' => 'POST', 'path' => self::RUNS_PREFIX, 'sync' => false],
            ],
        ];
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array{0: int, 1: array<string, mixed>}
     */
    private function submit(?array $body): array
    {
        if ($body === null) {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                '请求体必须为 JSON 对象')];
        }
        $artifactPath = (string) ($body['artifactPath'] ?? $body['projectPath'] ?? '');
        if ($artifactPath === '') {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                'artifactPath 必填（worker-v1 analysis-request 契约）')];
        }
        $requestedEngine = isset($body['engine']) ? (string) $body['engine'] : null;
        $frameworkHint = 'auto';
        if (isset($body['analyzerOptions']['framework']) && is_string($body['analyzerOptions']['framework'])) {
            $frameworkHint = $body['analyzerOptions']['framework'];
        }
        $runId = isset($body['analysisRunId']) && is_string($body['analysisRunId']) && $body['analysisRunId'] !== ''
            ? $body['analysisRunId']
            : 'php-' . bin2hex(random_bytes(6));
        if (!RunStore::isValidRunId($runId)) {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                '非法 analysisRunId：仅允许 [A-Za-z0-9._-]')];
        }

        $this->store->purgeExpired();
        $this->store->create($runId, ['artifactPath' => $artifactPath, 'engine' => $requestedEngine]);
        // OOM Fatal 等不可 catch 的进程级终止：shutdown 钩子把滞留 RUNNING 的 run 落为 FAILED，
        // 防止客户端轮询空转（正常完成/异常路径在钩子执行时已是终态，自动幂等跳过）
        $store = $this->store;
        register_shutdown_function(static fn (): bool => self::failIfRunning($store, $runId));
        try {
            $facts = $this->pipeline->run($artifactPath, $frameworkHint);
            $this->store->complete($runId, $facts);
        } catch (\Throwable $e) {
            $this->store->fail($runId, $e->getMessage());
        }
        $run = $this->store->read($runId) ?? [];
        $state = (string) ($run['state'] ?? 'FAILED');
        return [200, [
            'analysisRunId' => $runId,
            'engine' => 'PHP_SAST',
            'state' => $state,
            'requestedEngine' => $requestedEngine,
            'effectiveEngine' => 'PHP_SAST',
            'degradedReason' => $state === 'FAILED' ? ($run['message'] ?? null) : null,
        ]];
    }

    /** @return array{0: int, 1: array<string, mixed>} */
    private function status(string $runId): array
    {
        $run = $this->store->read($runId);
        if ($run === null) {
            return [404, WorkerError::body(WorkerError::NOT_FOUND, 'analysisRun 不存在: ' . $runId)];
        }
        $state = (string) ($run['state'] ?? 'RUNNING');
        return [200, [
            'analysisRunId' => $runId,
            'engine' => (string) ($run['engine'] ?? 'PHP_SAST'),
            'state' => $state,
            'progressPercent' => $state === 'COMPLETED' ? 100 : ($state === 'RUNNING' ? 50 : 0),
            'stage' => $state,
            'message' => $run['message'] ?? null,
        ]];
    }

    /** @return array{0: int, 1: array<string, mixed>} */
    private function result(string $runId): array
    {
        $run = $this->store->read($runId);
        if ($run === null) {
            return [404, WorkerError::body(WorkerError::NOT_FOUND, 'analysisRun 不存在: ' . $runId)];
        }
        $state = (string) ($run['state'] ?? 'RUNNING');
        if ($state !== 'COMPLETED' || !is_array($run['facts'] ?? null)) {
            return [409, WorkerError::body(WorkerError::WORKER_RESULT_NOT_READY,
                '结果未就绪 state=' . $state . ($run['message'] ? ' message=' . $run['message'] : ''),
                $state !== 'FAILED')];
        }
        return [200, [
            'analysisRunId' => $runId,
            'engine' => (string) ($run['engine'] ?? 'PHP_SAST'),
            'state' => 'COMPLETED',
            'facts' => $run['facts'],
        ]];
    }

    /** @return array{0: int, 1: array<string, mixed>} */
    private function cancel(string $runId): array
    {
        $run = $this->store->read($runId);
        if ($run === null) {
            return [404, WorkerError::body(WorkerError::NOT_FOUND, 'analysisRun 不存在: ' . $runId)];
        }
        if (($run['state'] ?? '') === 'RUNNING') {
            $this->store->fail($runId, 'cancelled');
        }
        $run = $this->store->read($runId) ?? $run;
        return [200, [
            'analysisRunId' => $runId,
            'engine' => (string) ($run['engine'] ?? 'PHP_SAST'),
            'state' => (string) ($run['state'] ?? 'CANCELLED'),
        ]];
    }
}
