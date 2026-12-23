<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * M-defect5 回归：数组字面量内嵌闭包注册。
 *
 * 修复前 assignTo 的 Array_ 分支提前 return、不写 closureOf 槽位键——
 * `$cfg = ['run' => function($x){...}]` 后 `$cfg['run']($tainted)` 解析不到
 * pseudo-callee（跨污点链漏检）。修复后字面槽位的闭包绑定 closureOf，
 * 与 $f = function 形态共用 T-02 解析路径。
 */
final class ArrayLiteralClosureTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $facts;

    protected function setUp(): void
    {
        $output = sys_get_temp_dir() . '/php-array-closure-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            __DIR__ . '/fixtures/vanilla/array-closure',
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败');
        $this->facts = json_decode((string) file_get_contents($output), true);
    }

    public function testArrayLiteralClosureSlotReceivesTaint(): void
    {
        // 正例：$cfg['run']($_GET['id']) → 槽位闭包形参 $x → SQL sink PROVEN
        //（修复前 0 finding 漏检）
        $sql = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === 'php-sql-injection-raw-query'
            && ($f['verdict'] ?? '') === 'PROVEN'));
        self::assertCount(1, $sql, '数组字面量内嵌闭包的调用点污点应到达闭包形参（修复前漏检）');
    }

    public function testArrowFunctionVariantStillProven(): void
    {
        // 正例（变体）：ArrowFunction 字面量槽位同路径注册
        $writes = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === 'php-path-traversal-write'
            && ($f['verdict'] ?? '') === 'PROVEN'));
        self::assertCount(1, $writes, 'ArrowFunction 槽位闭包污点链应 PROVEN');
    }

    public function testClosureBodyWithoutTaintedArgStaysClean(): void
    {
        // 负例：闭包体 Sink 实参为形参外的干净变量（$safeLiteral 未定义）——
        // 闭包定义点的内联分析不得产 finding（调用点污点落在形参 $c 上）
        $exec = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === 'php-command-injection'
            && ($f['verdict'] ?? '') !== ''));
        self::assertSame([], $exec, '闭包内未受污点实参影响的 Sink 不产 finding');
    }
}
