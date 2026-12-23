<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * M-defect8 回归：嵌套命名函数（方法体/函数体内 function f(){} 条件声明）。
 *
 * 修复前 CallableCollector 对 ClassMethod/Function_ 返回 DONT_TRAVERSE_CHILDREN——
 * 嵌套函数不入 callables，调用图有符号（图侧 FactVisitor 早已登记）而污点侧断链。
 * 修复后按 PHP 条件声明语义 may 保守收集（宿主执行到才声明，声明后即全局函数，
 * 不归属宿主类）；污点遍历经 Phase B 正常传播。
 */
final class NestedNamedFunctionTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $facts;

    protected function setUp(): void
    {
        $output = sys_get_temp_dir() . '/php-nested-fn-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            __DIR__ . '/fixtures/vanilla/nested-fn',
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败');
        $this->facts = json_decode((string) file_get_contents($output), true);
    }

    public function testNestedFunctionCallChainProven(): void
    {
        // 正例：runner 内声明 sinkHelper 并以污点实参调用 → sink PROVEN
        //（修复前嵌套函数不在 callables，Phase B 无绑定面，0 finding 漏检）
        $sink = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['logicalId'] ?? '') === 'php:index.php#sinkHelper'
            && ($f['verdict'] ?? '') === 'PROVEN'));
        self::assertCount(1, $sink, '嵌套命名函数应进入 callables 并承接污点传播（修复前漏检）');
    }

    public function testNestedFunctionBelongsToGlobalScopeNotHostClass(): void
    {
        // 口径锁定：嵌套函数是全局函数（图侧 function 符号、class 归属为空），
        // 不作为宿主类方法注册（防 Class::f 错标）
        $symbols = array_values(array_filter($this->facts['symbols'] ?? [], static fn(array $s): bool =>
            ($s['name'] ?? '') === 'sinkHelper'));
        self::assertNotEmpty($symbols, '图侧应登记嵌套函数符号');
        foreach ($symbols as $symbol) {
            self::assertSame('function', $symbol['kind'] ?? '', '嵌套函数应为 function 符号');
        }
    }

    public function testNestedFunctionWithCleanParamStaysClean(): void
    {
        // 负例：cleanHelper 的 Sink 实参为形参外干净常量——不产 finding
        $clean = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['logicalId'] ?? '') === 'php:index.php#cleanHelper'));
        self::assertSame([], $clean, '干净嵌套函数不产 finding');
    }
}
