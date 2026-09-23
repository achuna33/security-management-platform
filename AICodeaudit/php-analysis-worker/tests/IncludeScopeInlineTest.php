<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * TODO-066 回归：include 作用域内联。
 *
 * 修复前：函数内 include 的被包含文件顶层按独立 file-scope 分析（params=[]），
 * 看不到包含者局部污点；被包含文件顶层 return 值也不流回 include 表达式。
 * ADR-B：finding 的 file/line = 被包含文件真实位置，logicalId = 包含者 callable。
 */
final class IncludeScopeInlineTest extends TestCase
{
    /**
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    private function proven(array $findings, string $fileSuffix, int $line): array
    {
        return array_values(array_filter($findings, static fn(array $f): bool =>
            str_ends_with((string) ($f['file'] ?? ''), $fileSuffix)
            && ($f['line'] ?? 0) === $line
            && ($f['verdict'] ?? '') === 'PROVEN'));
    }

    /** @return array<string, mixed> */
    private function factsFor(string $fixtureRel): array
    {
        $output = sys_get_temp_dir() . '/php-include-scope-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            __DIR__ . '/fixtures/vanilla/include-scope/' . $fixtureRel,
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败: ' . $fixtureRel);
        return json_decode((string) file_get_contents($output), true);
    }

    /**
     * 主用例（攻击者视角）：函数内 include 模板读包含者局部污点 → PROVEN，
     * 且 file/line 归属被包含文件真实位置、logicalId 为包含者方法（ADR-B）。
     */
    public function testFuncIncludeLocalTaintProven(): void
    {
        $facts = $this->factsFor('func-include');
        $sink = $this->proven($facts['findings'] ?? [], 'tpl.php', 2);
        self::assertCount(1, $sink, '函数内 include 传递局部污点应 PROVEN（修复前 0 finding 漏检）');
        self::assertSame('tpl.php', (string) ($sink[0]['file'] ?? ''), 'file 归属被包含文件');
        self::assertSame('php:run.php#render', (string) ($sink[0]['logicalId'] ?? ''), 'logicalId 为包含者方法（栈语义）');
    }

    /**
     * config 形态：被包含文件顶层 return 值成为 include 表达式值，污点流回包含者。
     * 同时验证声明语句跳过（config.php 内 configHelper 函数声明不触发内联副作用）。
     */
    public function testConfigReturnValueFlowsBack(): void
    {
        $facts = $this->factsFor('config-return');
        $sink = $this->proven($facts['findings'] ?? [], 'entry.php', 13);
        self::assertCount(1, $sink, 'include 表达式值（被包含文件 return）污点应流回下游 sink');
    }

    /**
     * A↔B include 环：同链去重 + 深度帽——不得死循环，且 B 顶层 sink 正常 PROVEN。
     */
    public function testIncludeCycleTerminatesAndStillProven(): void
    {
        $facts = $this->factsFor('cycle'); // 内部 assertSame(0, exit) 已保证不死循环
        $sink = $this->proven($facts['findings'] ?? [], 'cycle-b.php', 3);
        self::assertCount(1, $sink, '环 include 下 B 顶层 sink 应 PROVEN（$payload 来自包含者局部）');
    }

    /**
     * 动态路径守卫：`include $tpl` 不可静态解析——file-inclusion sink 兜底行为不变。
     */
    public function testDynamicPathBehaviorUnchanged(): void
    {
        $facts = $this->factsFor('dynamic-path');
        $hit = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === 'php-file-inclusion'));
        self::assertCount(1, $hit, '变量路径 include 的 file-inclusion 兜底必须保留');
    }

    /**
     * 验收 §6 第 7 条：被包含文件同 sink 行同时命中内联污点（$cmd）与独立
     * file-scope 污点（$_GET）——双报由 dedup（ruleCode|file|line）收敛为单条。
     */
    public function testDualReportConvergedByDedup(): void
    {
        $facts = $this->factsFor('dual-report');
        $hits = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === 'php-command-injection' && ($f['line'] ?? 0) === 2));
        self::assertCount(1, $hits, '内联与独立 file-scope 双报须收敛为单条最高档（PROVEN）');
        self::assertSame('PROVEN', (string) ($hits[0]['verdict'] ?? ''));
    }

    /**
     * ADR-C：图侧档案化——字面量可解析的 include 行 to=被包含文件相对路径 +
     * resolvedIncludePath 字段；不产 calleeLogicalId（不建 CALLS 边）。
     */
    public function testExtractorResolvedIncludePath(): void
    {
        $facts = $this->factsFor('func-include');
        $hit = null;
        foreach (($facts['calls'] ?? []) as $call) {
            if (($call['kind'] ?? '') === 'include') {
                $hit = $call;
            }
        }
        self::assertNotNull($hit, 'include 边应存在');
        self::assertSame('tpl.php', (string) ($hit['to'] ?? ''), 'to = 被包含文件相对路径');
        self::assertSame('tpl.php', (string) ($hit['resolvedIncludePath'] ?? ''), 'resolvedIncludePath 档案字段');
        self::assertArrayNotHasKey('calleeLogicalId', $hit, 'ADR-C：不产 calleeLogicalId');
    }
}
