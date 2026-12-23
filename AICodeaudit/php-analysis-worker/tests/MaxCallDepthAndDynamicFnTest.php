<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use AICodeaudit\PhpAnalysisWorker\CliApplication;
use AICodeaudit\PhpAnalysisWorker\Server\RunStore;
use AICodeaudit\PhpAnalysisWorker\Server\ServerRouter;
use AICodeaudit\PhpAnalysisWorker\Taint\TaintEngine;
use PHPUnit\Framework\TestCase;

/**
 * M-R3：跨方法深度帽与 `$fn(...)` 字面量 / 不可解析路径。
 * 经 CLI、HTTP、共享管线驱动真实 analyze 入口。
 */
final class MaxCallDepthAndDynamicFnTest extends TestCase
{
    private const SINK = 'php:chain.php#hop9';

    public function testResolveMaxCallDepthBounds(): void
    {
        // T-01 解钳：显式请求是 power-user 语义，无候选也允许至绝对帽 14；缺省仍 8
        self::assertSame(8, TaintEngine::resolveMaxCallDepth([]));
        self::assertSame(8, TaintEngine::resolveMaxCallDepth([
            'candidateSinkMethods' => [],
        ]));
        self::assertSame(12, TaintEngine::resolveMaxCallDepth(['maxCallDepth' => 12]));
        self::assertSame(12, TaintEngine::resolveMaxCallDepth([
            'candidateSinkMethods' => [],
            'maxCallDepth' => 12,
        ]));
        self::assertSame(14, TaintEngine::resolveMaxCallDepth([
            'candidateSinkMethods' => [self::SINK],
            'maxCallDepth' => 99,
        ]));
        self::assertSame(14, TaintEngine::resolveMaxCallDepth([
            'candidateSinkMethods' => [self::SINK],
            'maxCallDepth' => 14,
        ]));
        self::assertSame(14, TaintEngine::resolveMaxCallDepth(['maxCallDepth' => 99]));
        self::assertSame(1, TaintEngine::resolveMaxCallDepth([
            'candidateSinkMethods' => [self::SINK],
            'maxCallDepth' => 1,
        ]));
        self::assertSame(5, TaintEngine::resolveMaxCallDepth([
            'maxCallDepth' => 5,
        ]));
    }

    public function testResolveDepthEscalationFlag(): void
    {
        // T-01 条件升档开关解析：bool / 'true' / '1' / 'on'；缺省与 'false' 关
        self::assertFalse(TaintEngine::resolveDepthEscalation([]));
        self::assertFalse(TaintEngine::resolveDepthEscalation(['depthEscalation' => false]));
        self::assertFalse(TaintEngine::resolveDepthEscalation(['depthEscalation' => 'false']));
        self::assertTrue(TaintEngine::resolveDepthEscalation(['depthEscalation' => true]));
        self::assertTrue(TaintEngine::resolveDepthEscalation(['depthEscalation' => 'true']));
        self::assertTrue(TaintEngine::resolveDepthEscalation(['depthEscalation' => 1]));
        self::assertTrue(TaintEngine::resolveDepthEscalation(['depthEscalation' => '1']));
    }

    public function testExplicitEscalationOffKeepsDefaultCapMiss(): void
    {
        // M-defect7 三态：depthEscalation=false 显式关闭时永不升档——默认帽 8 的漏检
        // 行为按显式关闭语义保留（修复前默认即关，本用例为升级后的负例锚点）
        $facts = $this->cliFacts('vanilla/depth-chain', [
            '--depth-escalation', 'false',
        ]);
        self::assertSame([], $this->proven($facts), '显式 depthEscalation=false，hop9 不得 PROVEN');
    }

    public function testAdaptiveEscalationReachesDeepSinkByDefault(): void
    {
        // M-defect7 自适应升档：未传 depthEscalation 且首遍触帽、前沿非空、耗时低于
        // 预算 × 50%（小项目恒满足）→ 单次升档重跑收口 hop9（修复前默认帽 8 漏检）
        $facts = $this->cliFacts('vanilla/depth-chain');
        $proven = $this->proven($facts);
        self::assertCount(1, $proven, '自适应升档应收口 hop9');
        self::assertSame(self::SINK, $proven[0]['logicalId']);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
    }

    public function testExplicitDepthWithoutCandidatesReachesDeepSink(): void
    {
        // T-01 解钳：显式 --max-call-depth 12 无图候选也生效（此前被钳回 8 静默失效）
        $facts = $this->cliFacts('vanilla/depth-chain', [
            '--max-call-depth', '12',
        ]);
        $proven = $this->proven($facts);
        self::assertCount(1, $proven, '显式请求 12（无候选）应收口 hop9');
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
        self::assertSame(self::SINK, $proven[0]['logicalId']);
    }

    public function testDepthEscalationReachesDeepSinkWithoutExplicitDepth(): void
    {
        // T-01 条件升档：默认帽 8 触帽丢弃前沿 → 加深 +4 重跑（8→12）收口 hop9；
        // 无 flag 时同 fixture 维持漏检（上一用例锁定）
        $facts = $this->cliFacts('vanilla/depth-chain', [
            '--depth-escalation',
        ]);
        $proven = $this->proven($facts);
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
        self::assertSame(self::SINK, $proven[0]['logicalId']);
    }

    public function testCandidatesAndDepthTwelveReachDeepSinkViaCli(): void
    {
        // M-defect7 三态后负例改挂显式关闭：有候选 + depthEscalation=false + 默认帽 8
        // → hop9 仍不可达（升档关闭语义锚点；修复前默认即关，原用例直接负例）
        $shallow = $this->cliFacts('vanilla/depth-chain', [
            '--candidate-sinks', self::SINK,
            '--depth-escalation', 'false',
        ]);
        self::assertSame([], $this->proven($shallow), '升档显式关闭且有候选时 hop9 仍不可达');

        // T-01 解钳守卫保持：显式 --max-call-depth 12 无条件生效
        $deep = $this->cliFacts('vanilla/depth-chain', [
            '--candidate-sinks', self::SINK,
            '--max-call-depth', '12',
        ]);
        $proven = $this->proven($deep);
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
        self::assertSame(self::SINK, $proven[0]['logicalId']);
    }

    public function testHttpBodyMaxCallDepthChangesEffectiveCap(): void
    {
        $store = new RunStore(sys_get_temp_dir() . '/aicodeaudit-php-worker-runs-test-' . uniqid('', true));
        $router = new ServerRouter(new AnalysisPipeline(), $store);

        [$status, $handle] = $router->handle('POST', '/worker/v2/analysis-runs', [
            'analysisRunId' => 'depth-http-1',
            'engine' => 'PHP_SAST',
            'artifactPath' => __DIR__ . '/fixtures/vanilla/depth-chain',
            'candidateSinkMethods' => [self::SINK],
            'maxCallDepth' => 12,
        ]);
        self::assertSame(202, $status);
        $this->waitForCompleted($router, 'depth-http-1');
        [$status2, $result] = $router->handle('GET', '/worker/v2/analysis-runs/depth-http-1/result', null);
        self::assertSame(200, $status2);
        $proven = $this->proven($result['facts'] ?? []);
        self::assertCount(1, $proven, 'HTTP maxCallDepth=12 + 候选应收口 hop9');
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
    }

    public function testHttpDepthEscalationTriState(): void
    {
        // M-defect7 HTTP 三态接线：depthEscalation=false 显式关闭（默认帽漏检语义保留）；
        // 未传 = 自适应（首遍触帽且预算充裕 → 单次升档收口 hop9）
        $store = new RunStore(sys_get_temp_dir() . '/aicodeaudit-php-worker-runs-test-' . uniqid('', true));
        $router = new ServerRouter(new AnalysisPipeline(), $store);

        [$status] = $router->handle('POST', '/worker/v2/analysis-runs', [
            'analysisRunId' => 'depth-http-off',
            'engine' => 'PHP_SAST',
            'artifactPath' => __DIR__ . '/fixtures/vanilla/depth-chain',
            'depthEscalation' => false,
        ]);
        self::assertSame(202, $status);
        $this->waitForCompleted($router, 'depth-http-off');
        [, $resultOff] = $router->handle('GET', '/worker/v2/analysis-runs/depth-http-off/result', null);
        self::assertSame([], $this->proven($resultOff['facts'] ?? []), '显式 false 永不升档（hop9 不得 PROVEN）');

        [$status2] = $router->handle('POST', '/worker/v2/analysis-runs', [
            'analysisRunId' => 'depth-http-auto',
            'engine' => 'PHP_SAST',
            'artifactPath' => __DIR__ . '/fixtures/vanilla/depth-chain',
        ]);
        self::assertSame(202, $status2);
        $this->waitForCompleted($router, 'depth-http-auto');
        [, $resultAuto] = $router->handle('GET', '/worker/v2/analysis-runs/depth-http-auto/result', null);
        $provenAuto = $this->proven($resultAuto['facts'] ?? []);
        self::assertCount(1, $provenAuto, '未传 depthEscalation 走自适应升档（hop9 应收口）');
        self::assertSame(self::SINK, $provenAuto[0]['logicalId']);
    }

    public function testLiteralFnResolvesToTargetNotCandidate(): void
    {
        $facts = $this->cliFacts('vanilla/fn-literal');
        $proven = $this->proven($facts);
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
        $candidates = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['verdict'] ?? '') === 'CANDIDATE'
            && ($f['ruleCode'] ?? '') === 'php-code-execution'));
        self::assertSame([], $candidates, '字面量 $fn 不得再报 code-execution CANDIDATE');
    }

    public function testUnresolvedFnWithTaintEmitsCandidate(): void
    {
        $facts = $this->cliFacts('vanilla/fn-unresolved');
        $candidates = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['verdict'] ?? '') === 'CANDIDATE'
            && ($f['file'] ?? '') === 'run.php'));
        self::assertNotEmpty($candidates);
        self::assertSame('php-code-execution', $candidates[0]['ruleCode']);
        self::assertSame([], $this->proven($facts));
    }

    public function testCallUserFuncArrayStoredPairResolvesTarget(): void
    {
        // T-03：$pair = ['Q','run']; call_user_func_array($pair, [tainted]) —— 数组对目标合成
        $facts = $this->cliFacts('vanilla/dynamic-fn');
        $proven = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['file'] ?? '') === 'call-user-func-array-literal.php'
            && ($f['verdict'] ?? '') === 'PROVEN'));
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
        self::assertSame('php:call-user-func-array-literal.php#run', $proven[0]['logicalId']);
    }

    public function testReflectionInvokeLiteralTargetProven(): void
    {
        // T-03：ReflectionMethod 字面量目标解析为真实调用（数据实参从 invoke index 1 起）
        $facts = $this->cliFacts('vanilla/dynamic-fn');
        $proven = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['file'] ?? '') === 'reflection-invoke.php'
            && ($f['verdict'] ?? '') === 'PROVEN'));
        self::assertCount(1, $proven);
        self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
    }

    public function testReflectionDynamicTargetEmitsCandidateWithMetadata(): void
    {
        // T-03：new ReflectionFunction($_GET[...]) 的 invoke —— 攻击者选函数 → CANDIDATE
        $facts = $this->cliFacts('vanilla/dynamic-fn');
        $candidates = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['file'] ?? '') === 'reflection-dynamic.php'
            && ($f['verdict'] ?? '') === 'CANDIDATE'));
        self::assertCount(1, $candidates);
        self::assertSame('php-code-execution', $candidates[0]['ruleCode']);
        self::assertSame('reflection-dynamic', $candidates[0]['dynamicDispatch'] ?? null);
    }

    public function testVariableVariableCandidateCarriesDispatchMetadata(): void
    {
        // T-03：$$var 诚实上限 CANDIDATE + dynamicDispatch 元数据（分诊过滤）
        $facts = $this->cliFacts('vanilla/dynamic-fn');
        $candidates = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['file'] ?? '') === 'variable-variable.php'
            && ($f['verdict'] ?? '') === 'CANDIDATE'));
        self::assertCount(1, $candidates);
        self::assertSame('php-command-injection', $candidates[0]['ruleCode']);
        self::assertSame('variable-variable', $candidates[0]['dynamicDispatch'] ?? null);
    }

    /**
     * @param list<string> $extra
     * @return array<string, mixed>
     */
    private function cliFacts(string $fixture, array $extra = []): array
    {
        $project = __DIR__ . '/fixtures/' . $fixture;
        $output = sys_get_temp_dir() . '/php-facts-' . uniqid('', true) . '.json';
        $argv = array_merge([
            'php-analyze',
            '--project',
            $project,
            '--output',
            $output,
            '--framework',
            'auto',
        ], $extra);
        $code = (new CliApplication())->run($argv);
        self::assertSame(0, $code, 'worker 对 ' . $fixture . ' 执行失败');
        self::assertFileExists($output);
        $facts = json_decode((string) file_get_contents($output), true);
        self::assertIsArray($facts);
        return $facts;
    }

    /**
     * @param array<string, mixed> $facts
     * @return list<array<string, mixed>>
     */
    private function proven(array $facts): array
    {
        return array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['verdict'] ?? '') === 'PROVEN'));
    }

    private function waitForCompleted(ServerRouter $router, string $runId): void
    {
        for ($i = 0; $i < 100; $i++) {
            [$status, $body] = $router->handle('GET', '/worker/v2/analysis-runs/' . $runId, null);
            if ($status === 200 && ($body['state'] ?? '') === 'COMPLETED') {
                return;
            }
            usleep(100_000);
        }
        self::fail('异步 PHP worker run 未在测试窗口内完成: ' . $runId);
    }
}
