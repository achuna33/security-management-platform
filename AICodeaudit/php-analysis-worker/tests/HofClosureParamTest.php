<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * TODO-065 批次 B 回归：HOF 闭包接收者调用链。
 *
 * 修复前：闭包【形参】作接收者（array_map(function (Svc $s) { $s->runQuery(...); }, ...)）
 * 双侧断链——图侧 FactVisitor 闭包不建作用域（receiverType 提示丢失）、污点侧
 * runClosure 不注入形参类型（varTypes 缺失）→ 跨方法传播断、命令注入漏检 0 finding。
 * ADR-2：闭包内类型可见集 = 宿主可见集 ∪ 形参类型（形参遮蔽同名），图侧与污点侧同规则。
 */
final class HofClosureParamTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $facts;

    protected function setUp(): void
    {
        $output = sys_get_temp_dir() . '/php-hof-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            __DIR__ . '/fixtures/vanilla/cross-file/hof-closure-param',
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败');
        $this->facts = json_decode((string) file_get_contents($output), true);
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    private function provenOnLine(array $findings, int $line): array
    {
        return array_values(array_filter($findings, static function (array $f) use ($line): bool {
            return ($f['line'] ?? 0) === $line && ($f['verdict'] ?? '') === 'PROVEN';
        }));
    }

    /**
     * 形态 1（批次 B 目标）：闭包形参接收者的跨方法污点链必须 PROVEN。
     */
    public function testClosureParamReceiverChainProven(): void
    {
        // SvcA::runQueryA 内 system 位于 Hof.php:11
        $sink = $this->provenOnLine($this->facts['findings'] ?? [], 11);
        self::assertCount(1, $sink, '闭包形参接收者链应 PROVEN（修复前 0 finding 漏检）');
        self::assertSame('php:Hof.php#runQueryA', (string) ($sink[0]['logicalId'] ?? ''), 'Sink 所在 callable 应为 SvcA::runQueryA');
    }

    /**
     * 形态 2（守卫，防修 A 断 B）：use 捕获接收者修复前后都必须保持 PROVEN。
     */
    public function testCapturedReceiverStillProven(): void
    {
        // SvcB::runQueryB 内 system 位于 Hof.php:19
        $sink = $this->provenOnLine($this->facts['findings'] ?? [], 19);
        self::assertCount(1, $sink, 'use 捕获接收者链必须保持 PROVEN（修 A 断 B 守卫）');
    }

    /**
     * ADR-2 同一性断言：图侧解析边目标 == 污点传播 sink 所在方法（字符串相等），
     * 防两侧各自解析、各漂各的。
     */
    public function testGraphEdgeAndTaintTargetIdentical(): void
    {
        $calleeA = null;
        $calleeB = null;
        foreach (($this->facts['calls'] ?? []) as $call) {
            $to = (string) ($call['to'] ?? '');
            if (($call['kind'] ?? '') !== 'instance' || $to === '') {
                continue;
            }
            if (str_ends_with($to, '->runQueryA') && $calleeA === null) {
                $calleeA = (string) ($call['calleeLogicalId'] ?? '');
            }
            if (str_ends_with($to, '->runQueryB') && $calleeB === null) {
                $calleeB = (string) ($call['calleeLogicalId'] ?? '');
            }
        }
        self::assertSame('php:Hof.php#runQueryA', $calleeA, '图侧必须解析出形参接收者调用边（修复前 unresolved）');
        self::assertSame('php:Hof.php#runQueryB', $calleeB, '图侧必须解析出捕获接收者调用边');
    }
}
