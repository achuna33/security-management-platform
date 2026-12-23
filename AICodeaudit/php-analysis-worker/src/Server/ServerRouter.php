<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Server;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use AICodeaudit\PhpAnalysisWorker\Inspect\InspectService;

/**
 * worker-v2 HTTP 路由（对齐 contracts/worker-v2/api.md）：
 *
 *   GET  /worker/v2/capabilities              能力发现
 *   POST /worker/v2/analysis-runs             提交异步 run（body=平台 AnalysisRequest 形态）
 *   GET  /worker/v2/analysis-runs/{id}        轮询状态（AnalysisStatus 形态）
 *   GET  /worker/v2/analysis-runs/{id}/result 取终态结果（facts envelope）
 *   POST /worker/v2/analysis-runs/{id}/cancel 幂等取消
 *   POST /worker/v2/inspect/{ast|syntax-tree|call-graph|cpg}
 *                                              代码审计页交互检视（同步；Server 读归档后
 *                                              内联下发 entryName+sourceText，worker 不触碰制品路径）
 *
 * 分析在提交请求内同步执行后落 RunStore，终态即时可见；错误统一走
 * worker-v2 error 契约（WorkerError::body）。纯函数式 handle() 便于单测。
 */
final class ServerRouter
{
    private const RUNS_PREFIX = '/worker/v2/analysis-runs';
    private const CAPABILITIES_PATH = '/worker/v2/capabilities';
    private const INSPECT_PREFIX = '/worker/v2/inspect/';
    private const INSPECT_AST = '/worker/v2/inspect/ast';
    private const INSPECT_SYNTAX_TREE = '/worker/v2/inspect/syntax-tree';
    private const INSPECT_CALL_GRAPH = '/worker/v2/inspect/call-graph';
    private const INSPECT_CPG = '/worker/v2/inspect/cpg';

    public function __construct(
        private AnalysisPipeline $pipeline = new AnalysisPipeline(),
        private RunStore $store = new RunStore(),
        private ?string $workerToken = null,
        private string $authHeaderName = 'X-Worker-Token',
        private ?string $runnerPath = null,
        private InspectService $inspect = new InspectService(),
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
     * @param array<string, string> $headers
     * @return array{0: int, 1: array<string, mixed>} [httpStatus, payload]
     */
    public function handle(string $method, string $path, ?array $body, array $headers = []): array
    {
        try {
            if (!$this->authorized($headers)) {
                return [401, WorkerError::body(WorkerError::UNAUTHORIZED,
                    '缺少或不匹配的 ' . $this->authHeaderName)];
            }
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

        if ($path === self::CAPABILITIES_PATH) {
            if ($method !== 'GET') {
                return [405, WorkerError::body(WorkerError::METHOD_NOT_ALLOWED,
                    'capabilities 仅支持 GET，当前 ' . $method)];
            }
            return [200, $this->capabilities()];
        }

        if (str_starts_with($path, self::INSPECT_PREFIX)) {
            if ($method !== 'POST') {
                return [405, WorkerError::body(WorkerError::METHOD_NOT_ALLOWED,
                    'inspect 端点仅支持 POST，当前 ' . $method)];
            }
            return $this->inspect($path, $body);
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
            // worker 日志通道（fail-closed：PHP_WORKER_TOKEN 未配置时一律 401）
            if (count($segments) === 2 && $segments[1] === 'logs') {
                if ($method !== 'GET') {
                    return [405, WorkerError::body(WorkerError::METHOD_NOT_ALLOWED,
                        'logs 仅支持 GET，当前 ' . $method)];
                }
                return $this->logs($runId);
            }
            // M-P3③：GET /analysis-runs/{id}/shards/{index}（分片取回，v2 客户端逐片合并）
            if (count($segments) === 3 && $segments[1] === 'shards' && $method === 'GET') {
                return $this->shard($runId, $segments[2]);
            }
            return [404, WorkerError::body(WorkerError::NOT_FOUND, '未知路径: ' . $path)];
        }

        return [404, WorkerError::body(WorkerError::NOT_FOUND, '未知路径: ' . $path)];
    }

    /** @return array<string, mixed> */
    private function capabilities(): array
    {
        return [
            'contractVersion' => 'worker-v2',
            'engine' => 'PHP_SAST',
            'language' => 'php',
            'capabilities' => [
                ['id' => 'analysis.runs', 'method' => 'POST', 'path' => self::RUNS_PREFIX, 'sync' => false],
                // M-P3③ facts v2：大项目分片输出（POST analyzerOptions.factsSharding.enabled 协商）
                ['id' => 'analysis.runs.shards', 'method' => 'GET',
                    'path' => self::RUNS_PREFIX . '/{id}/shards/{index}', 'sync' => true],
                // 代码审计页交互检视（Server 读归档内联下发源码，同步返回）
                ['id' => 'inspect.ast', 'method' => 'POST', 'path' => self::INSPECT_AST, 'sync' => true],
                ['id' => 'inspect.syntax_tree', 'method' => 'POST', 'path' => self::INSPECT_SYNTAX_TREE, 'sync' => true],
                ['id' => 'inspect.call_graph', 'method' => 'POST', 'path' => self::INSPECT_CALL_GRAPH, 'sync' => true],
                ['id' => 'inspect.cpg', 'method' => 'POST', 'path' => self::INSPECT_CPG, 'sync' => true],
            ],
        ];
    }

    /**
     * inspect.* 同步检视：body {entryName, sourceText}，响应带 parseError=false/truncated；
     * 源码语法错误 200 + parseError=true 带内返回（对齐 go ast-dump 契约语义）。
     *
     * @param array<string, mixed>|null $body
     * @return array{0: int, 1: array<string, mixed>}
     */
    private function inspect(string $path, ?array $body): array
    {
        if ($body === null) {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                '请求体必须为 JSON 对象')];
        }
        $entryName = isset($body['entryName']) && is_string($body['entryName']) && $body['entryName'] !== ''
            ? $body['entryName'] : 'source.php';
        if (!isset($body['sourceText']) || !is_string($body['sourceText'])) {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                'sourceText 必填（string）')];
        }
        if (strlen($body['sourceText']) > InspectService::MAX_SOURCE_BYTES) {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                'sourceText 超过 512 KiB 上限（inspect.* 同步端点）')];
        }

        $result = match ($path) {
            self::INSPECT_AST => $this->inspect->astDump($entryName, $body['sourceText']),
            self::INSPECT_SYNTAX_TREE => $this->inspect->syntaxTree($entryName, $body['sourceText']),
            self::INSPECT_CALL_GRAPH => $this->inspect->callGraph($entryName, $body['sourceText']),
            self::INSPECT_CPG => $this->inspect->cpg($entryName, $body['sourceText']),
            default => null,
        };
        if ($result === null) {
            return [404, WorkerError::body(WorkerError::NOT_FOUND, '未知 inspect 路径: ' . $path)];
        }
        return [200, $result];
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
                'artifactPath 必填（worker-v2 analysis-request 契约）')];
        }
        $requestedEngine = isset($body['engine']) ? (string) $body['engine'] : null;
        $frameworkHint = 'auto';
        if (isset($body['analyzerOptions']['framework']) && is_string($body['analyzerOptions']['framework'])) {
            $frameworkHint = $body['analyzerOptions']['framework'];
        }
        // 三期 M-Q0 规则包：analyzerOptions.phpRulePack（JSON 字符串，64KB 上限在 worker 侧校验）
        $rulePack = isset($body['analyzerOptions']['phpRulePack']) && is_string($body['analyzerOptions']['phpRulePack'])
            ? $body['analyzerOptions']['phpRulePack'] : null;
        // M-P3 增量：平台 AnalysisRequest.changedFiles（相对路径列表）非空 → 增量分析
        $changedFiles = null;
        if (isset($body['changedFiles']) && is_array($body['changedFiles'])) {
            $changed = array_values(array_filter($body['changedFiles'], 'is_string'));
            if ($changed !== []) {
                $changedFiles = $changed;
            }
        }
        $candidateSinkMethods = null;
        if (isset($body['candidateSinkMethods']) && is_array($body['candidateSinkMethods'])) {
            $candidates = array_values(array_filter($body['candidateSinkMethods'], 'is_string'));
            if (count($candidates) > 2000) {
                return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                    'candidateSinkMethods 不得超过 2000 个')];
            }
            if ($candidates !== []) {
                $candidateSinkMethods = $candidates;
            }
        }
        $maxCallDepth = null;
        if (isset($body['maxCallDepth']) && is_numeric($body['maxCallDepth'])) {
            $parsedDepth = (int) $body['maxCallDepth'];
            if ($parsedDepth > 0) {
                $maxCallDepth = $parsedDepth;
            }
        }
        // T-01/M-defect7 条件升档三态：未传（null）=自适应升档（首遍触帽且时间预算充裕时
        // 单次升档）；true/'true'/'1'/'on' = 强制升档（触帽即升档，可多跳）；
        // false/'false'/'0'/'off' = 显式关闭（永不升档，语义不变）；未知值按未传处理
        $depthEscalation = null;
        if (array_key_exists('depthEscalation', $body)) {
            $flag = $body['depthEscalation'];
            $depthEscalation = is_bool($flag)
                ? $flag
                : (in_array($flag, [1, '1', 'true', 'on'], true)
                    ? true
                    : (in_array($flag, [0, '0', 'false', 'off', ''], true) ? false : null));
        }
        // M-defect7 自适应升档时间预算（秒）：缺省 worker 内部默认 300
        $timeoutBudgetSeconds = null;
        if (isset($body['timeoutBudgetSeconds']) && is_numeric($body['timeoutBudgetSeconds'])
            && (int) $body['timeoutBudgetSeconds'] > 0) {
            $timeoutBudgetSeconds = (int) $body['timeoutBudgetSeconds'];
        }
        // M-defect6 vendor 按需符号解析开关：默认开启；analyzerOptions.vendorSymbols
        // （或顶层 vendorSymbols）= false 显式关闭
        $vendorSymbols = null;
        if (isset($body['analyzerOptions']['vendorSymbols'])) {
            $vendorFlag = $body['analyzerOptions']['vendorSymbols'];
        } elseif (isset($body['vendorSymbols'])) {
            $vendorFlag = $body['vendorSymbols'];
        } else {
            $vendorFlag = null;
        }
        if ($vendorFlag !== null) {
            $vendorSymbols = is_bool($vendorFlag)
                ? $vendorFlag
                : !in_array($vendorFlag, [0, '0', 'false', 'off', ''], true);
        }
        // M-P3③ 分片协商：analyzerOptions.factsSharding.enabled=true（大项目 facts 按文件组分片）
        $shardingEnabled = (bool) ($body['analyzerOptions']['factsSharding']['enabled'] ?? false);
        $shardFiles = (int) ($body['analyzerOptions']['factsSharding']['targetShardFiles'] ?? 100);
        if ($shardFiles < 10) {
            $shardFiles = 10;
        }
        if ($shardFiles > 10000) {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                'targetShardFiles 不得超过 10000')];
        }
        if ($rulePack !== null && strlen($rulePack) > 65536) {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                'phpRulePack 不得超过 64KB')];
        }
        $runId = isset($body['analysisRunId']) && is_string($body['analysisRunId']) && $body['analysisRunId'] !== ''
            ? $body['analysisRunId']
            : 'php-' . bin2hex(random_bytes(6));
        if (!RunStore::isValidRunId($runId)) {
            return [400, WorkerError::body(WorkerError::VALIDATION_FAILED,
                '非法 analysisRunId：仅允许 [A-Za-z0-9._-]')];
        }

        $this->store->purgeExpired();
        $created = $this->store->create($runId, [
            'artifactPath' => $artifactPath,
            'engine' => $requestedEngine,
            'framework' => $frameworkHint,
            'changedFiles' => $changedFiles,
            'candidateSinkMethods' => $candidateSinkMethods,
            'maxCallDepth' => $maxCallDepth,
            'depthEscalation' => $depthEscalation, // 三态：null=自适应 / true / false
            'timeoutBudgetSeconds' => $timeoutBudgetSeconds,
            'vendorSymbols' => $vendorSymbols,
            'rulePack' => $rulePack,
            'shardingEnabled' => $shardingEnabled,
            'targetShardFiles' => $shardFiles,
        ]);
        if (!$created) {
            return [409, WorkerError::body(WorkerError::CONFLICT,
                'analysisRunId 已存在: ' . $runId)];
        }
        $this->store->appendLog($runId, '运行已受理 制品=' . $artifactPath
            . ' 框架=' . $frameworkHint
            . ' 变更文件=' . (is_array($changedFiles) ? count($changedFiles) : 0)
            . ' 候选方法=' . (is_array($candidateSinkMethods) ? count($candidateSinkMethods) : 0));
        if (!$this->spawn($runId)) {
            $this->store->fail($runId, '无法启动 PHP analysis worker 子进程');
            $this->store->appendLog($runId, '子进程启动失败：无法启动 PHP 分析子进程');
        }
        $run = $this->store->read($runId) ?? [];
        $state = (string) ($run['state'] ?? 'FAILED');
        return [202, [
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
        $meta = is_array($run['shardsMeta'] ?? null) ? $run['shardsMeta'] : null;
        if ($state !== 'COMPLETED' && !is_array($run['facts'] ?? null) && $meta === null) {
            return [409, WorkerError::body(WorkerError::WORKER_RESULT_NOT_READY,
                '结果未就绪 state=' . $state . ($run['message'] ? ' message=' . $run['message'] : ''),
                $state !== 'FAILED')];
        }
        $response = [
            'analysisRunId' => $runId,
            'engine' => (string) ($run['engine'] ?? 'PHP_SAST'),
            'state' => 'COMPLETED',
        ];
        if ($meta !== null) {
            // v2 分片清单（主文件仅元数据，片在 {runId}.shard.{i}.json——轮询零读写放大）
            $response['facts'] = null;
            $response['factsShards'] = [
                'version' => 2,
                'count' => (int) ($meta['count'] ?? 0),
                'path' => self::RUNS_PREFIX . '/' . $runId . '/shards/{index}',
            ];
        } else {
            $response['facts'] = $run['facts'];
        }
        return [200, $response];
    }

    /** @return array{0: int, 1: array<string, mixed>} */
    private function shard(string $runId, string $indexRaw): array
    {
        $run = $this->store->read($runId);
        if ($run === null) {
            return [404, WorkerError::body(WorkerError::NOT_FOUND, 'analysisRun 不存在: ' . $runId)];
        }
        $meta = $run['shardsMeta'] ?? null;
        if (!is_array($meta)) {
            return [409, WorkerError::body(WorkerError::WORKER_RESULT_NOT_READY,
                '该 run 非分片结果（v1 单体 facts 在 result 端点）')];
        }
        $index = (int) $indexRaw;
        $count = (int) ($meta['count'] ?? 0);
        if ((string) $index !== $indexRaw || $index < 0 || $index >= $count) {
            return [404, WorkerError::body(WorkerError::NOT_FOUND,
                '分片索引越界: ' . $indexRaw . '（0..' . ($count - 1) . '）')];
        }
        $shard = $this->store->readShard($runId, $index);
        if ($shard === null) {
            return [404, WorkerError::body(WorkerError::NOT_FOUND, '分片文件缺失: ' . $index)];
        }
        return [200, $shard];
    }

    /** @return array{0: int, 1: array<string, mixed>} */
    private function cancel(string $runId): array
    {
        $run = $this->store->read($runId);
        if ($run === null) {
            return [404, WorkerError::body(WorkerError::NOT_FOUND, 'analysisRun 不存在: ' . $runId)];
        }
        if (($run['state'] ?? '') === 'RUNNING') {
            $this->store->cancel($runId);
            $this->store->appendLog($runId, '收到取消请求');
        }
        $run = $this->store->read($runId) ?? $run;
        return [200, [
            'analysisRunId' => $runId,
            'engine' => (string) ($run['engine'] ?? 'PHP_SAST'),
            'state' => (string) ($run['state'] ?? 'CANCELLED'),
        ]];
    }

    /**
     * worker 日志通道读取：{runId}.log 尾部行（子进程 stdout/stderr + 生命周期行）。
     * fail-closed：token 未配置时 401（区别于存量端点空 token 放行的兼容行为）。
     */
    private function logs(string $runId): array
    {
        if ($this->workerToken === null || trim($this->workerToken) === '') {
            return [401, WorkerError::body(WorkerError::UNAUTHORIZED,
                'PHP_WORKER_TOKEN 未配置，logs 端点拒绝服务')];
        }
        $run = $this->store->read($runId);
        if ($run === null) {
            return [404, WorkerError::body(WorkerError::NOT_FOUND, 'analysisRun 不存在: ' . $runId)];
        }
        [$lines, $exists] = $this->store->tailLog($runId, 5000);
        $content = '# 引擎=PHP_SAST 来源=worker 状态=' . ($run['state'] ?? 'UNKNOWN')
            . ' 行数=' . count($lines) . "\n" . implode("\n", $lines) . ($lines !== [] ? "\n" : '');
        return [200, [
            'analysisRunId' => $runId,
            'engine' => 'PHP_SAST',
            'state' => (string) ($run['state'] ?? 'UNKNOWN'),
            'content' => $exists ? $content : '',
            'lineCount' => count($lines),
        ]];
    }

    /** @param array<string, string> $headers */
    private function authorized(array $headers): bool
    {
        $expected = $this->workerToken;
        if ($expected === null || trim($expected) === '') {
            return true;
        }
        $provided = null;
        foreach ($headers as $name => $value) {
            if (strtolower($name) === strtolower($this->authHeaderName)) {
                $provided = $value;
                break;
            }
        }
        return is_string($provided) && hash_equals($expected, $provided);
    }

    private function spawn(string $runId): bool
    {
        $runner = $this->runnerPath ?? dirname(__DIR__, 2) . '/bin/php-run';
        if (!is_file($runner)) {
            return false;
        }
        $command = [
            PHP_BINARY,
            $runner,
            '--run-dir',
            $this->store->directory(),
            '--run-id',
            $runId,
        ];
        $pipes = [];
        $escaped = array_map('escapeshellarg', $command);
        $output = [];
        $code = 0;
        // worker 日志通道：子进程 stdout/stderr 重定向到每 run 日志文件（不再丢进 /dev/null）
        @exec(implode(' ', $escaped) . ' >> ' . escapeshellarg($this->store->logPath($runId))
            . ' 2>&1 & echo $!', $output, $code);
        if ($code !== 0 || $output === []) {
            return false;
        }
        $pid = (int) trim((string) end($output));
        if ($pid <= 0) {
            return false;
        }
        $this->store->setPid($runId, $pid);
        return true;
    }
}
