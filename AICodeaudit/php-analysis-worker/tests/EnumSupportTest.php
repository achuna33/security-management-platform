<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * TODO-065 批次 C 回归：PHP 8.1 enum 符号支持。
 *
 * 修复前 Enum_ 在 extractor/CallableCollector 均无分支：enum 不入符号索引
 * （对 enum 的调用全断）、enum 方法体不被污点分析（方法内 sink 漏检）、
 * 同文件多 enum 同名方法的 logicalId 互相覆盖（图侧 #file-scope::m、污点侧 #m）。
 * ADR-3：enum 以 kind='class' + isEnum=true 入档（消费方零分支），parent=null，
 * interfaces 只登记显式 implements（隐式 UnitEnum/JsonSerializable 不登记）。
 */
final class EnumSupportTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $facts;

    protected function setUp(): void
    {
        $output = sys_get_temp_dir() . '/php-enum-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            __DIR__ . '/fixtures/vanilla/cross-file/enum-chain',
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败');
        $this->facts = json_decode((string) file_get_contents($output), true);
    }

    /**
     * 双 enum 同名方法（碰撞场景）各自的 sink 必须独立 PROVEN——
     * 修复前 0 finding（logicalId 覆盖 + enum 不入索引双重断链）。
     */
    public function testDualEnumSameNameMethodChainsProven(): void
    {
        $findings = $this->facts['findings'] ?? [];
        $on = static function (int $line) use ($findings): array {
            return array_values(array_filter($findings, static fn(array $f): bool =>
                ($f['line'] ?? 0) === $line && ($f['verdict'] ?? '') === 'PROVEN'));
        };
        // Status::labelA 内 system 位于 Enums.php:20；Other::labelA 内 system 位于 :28
        self::assertCount(1, $on(20), 'Status::labelA sink 应 PROVEN（修复前 0 finding 漏检）');
        self::assertCount(1, $on(28), 'Other::labelA sink 应 PROVEN（同名碰撞不互相覆盖）');
        self::assertSame('php:Enums.php#Status::labelA', $on(20)[0]['logicalId'] ?? '', '碰撞限定 logicalId（图侧口径一致）');
        self::assertSame('php:Enums.php#Other::labelA', $on(28)[0]['logicalId'] ?? '');
    }

    /**
     * ADR-3：enum 类符号 kind='class' + isEnum=true，parent=null，
     * interfaces 只登记显式 implements（隐式接口不进 implementorsOf 倒排）。
     */
    public function testEnumSymbolsRegistered(): void
    {
        $byName = [];
        foreach (($this->facts['symbols'] ?? []) as $sym) {
            if (($sym['kind'] ?? '') === 'class' && in_array($sym['name'] ?? '', ['Status', 'Other'], true)) {
                $byName[$sym['name']] = $sym;
            }
        }
        self::assertCount(2, $byName, '双 enum 类符号均应注册（修复前 enum 不入索引）');
        self::assertTrue((bool) ($byName['Status']['isEnum'] ?? false), 'isEnum 新字段');
        self::assertArrayHasKey('parent', $byName['Status'], 'parent 字段应存在');
        self::assertNull($byName['Status']['parent'], 'enum 无 extends，parent=null');
        self::assertSame(['HasLabel'], $byName['Status']['interfaces'] ?? null, '只登记显式 implements');
        self::assertSame([], $byName['Other']['interfaces'] ?? null, '无 implements 时为空');
    }

    /**
     * 对 enum 的静态调用边必须解析（修复前 classesByFqcn 无 enum → unresolved）。
     */
    public function testEnumStaticCallEdgesResolved(): void
    {
        $resolved = [];
        foreach (($this->facts['calls'] ?? []) as $call) {
            if (($call['kind'] ?? '') === 'static' && str_contains((string) ($call['to'] ?? ''), '::labelA')) {
                $resolved[(string) ($call['to'] ?? '')] = (string) ($call['calleeLogicalId'] ?? '');
            }
        }
        self::assertSame('php:Enums.php#Status::labelA', $resolved['Status::labelA'] ?? null);
        self::assertSame('php:Enums.php#Other::labelA', $resolved['Other::labelA'] ?? null);
    }
}
