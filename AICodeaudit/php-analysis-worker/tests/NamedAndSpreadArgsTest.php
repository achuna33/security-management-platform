<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use AICodeaudit\PhpAnalysisWorker\Taint\TaintEngine;
use PHPUnit\Framework\TestCase;

/**
 * M-defect1 回归：命名实参 / 展开实参的槽位绑定。
 *
 * 修复前实参一律按源码下标绑形参：`q(second: $tainted)` 的污点落到 $first（错绑漏检）、
 * `w(extra: $tainted)` 的污点落到 $cmd（错绑误报）、`f(...['a', $tainted])` 的污点落到
 * $a（展开漏检）。修复后命名按形参名、展开按展开序；magic/dispatch/Reflection 固定
 * 槽位偏移语义保持不变（由 MaxCallDepthAndDynamicFnTest 与 TaintEngineFactsTest 锁定）。
 */
final class NamedAndSpreadArgsTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $facts;

    protected function setUp(): void
    {
        $output = sys_get_temp_dir() . '/php-named-args-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            __DIR__ . '/fixtures/vanilla/named-args',
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败');
        $this->facts = json_decode((string) file_get_contents($output), true);
    }

    public function testResolveDepthEscalationModeTriState(): void
    {
        // M-defect7 三态解析契约（同文件相邻用例锁定升档行为，此处锁定解析口径）
        self::assertSame('auto', TaintEngine::resolveDepthEscalationMode([]));
        self::assertSame('auto', TaintEngine::resolveDepthEscalationMode(['depthEscalation' => null]));
        self::assertSame('on', TaintEngine::resolveDepthEscalationMode(['depthEscalation' => true]));
        self::assertSame('on', TaintEngine::resolveDepthEscalationMode(['depthEscalation' => 'true']));
        self::assertSame('on', TaintEngine::resolveDepthEscalationMode(['depthEscalation' => '1']));
        self::assertSame('off', TaintEngine::resolveDepthEscalationMode(['depthEscalation' => false]));
        self::assertSame('off', TaintEngine::resolveDepthEscalationMode(['depthEscalation' => 'false']));
        self::assertSame('off', TaintEngine::resolveDepthEscalationMode(['depthEscalation' => '0']));
        self::assertSame('auto', TaintEngine::resolveDepthEscalationMode(['depthEscalation' => 'garbage']));
    }

    public function testNamedArgBindsByParamName(): void
    {
        // 正例 1：污点在命名实参 second（槽 1）——修复前按位置错绑 $first 漏检
        $second = $this->provenOnLine(6);
        self::assertCount(1, $second, '命名实参 second 的污点必须绑到形参槽 1（修复前 0 finding 漏检）');
        self::assertSame('php:index.php#querySecond', $second[0]['logicalId']);
        // 正例 2：污点在命名实参 first（槽 0）——按名与按位一致（回归锚点）
        self::assertCount(1, $this->provenOnLine(7));
    }

    public function testNamedArgNotMisboundToOtherParam(): void
    {
        // 负例：污点在命名实参 extra（槽 1），sink 用 $cmd（槽 0）——
        // 修复前位置错绑会把污点绑到 $cmd 误报；修复后不得产 finding
        $misbound = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['logicalId'] ?? '') === 'php:index.php#execExtra'
            && ($f['verdict'] ?? '') === 'PROVEN'));
        self::assertSame([], $misbound, '命名实参按名绑定后 extra 污点不得流向 $cmd sink');
    }

    public function testLiteralSpreadExpandsByPosition(): void
    {
        // 正例：字面量展开实参按展开序绑定——污点在第 2 位（槽 1），sink 用 $b；
        // 修复前整个展开实参按 index 0 错绑 $a 漏检
        $spread = $this->provenOnLine(9);
        self::assertCount(1, $spread, '字面量展开实参应按展开序绑定（修复前漏检）');
        self::assertSame('php:index.php#spreadBind', $spread[0]['logicalId']);
    }

    public function testUnknownSpreadBindsConservativelyToAllSlots(): void
    {
        // 正例：不可确定的展开实参（...$_GET[...]）may 绑定全部形参槽——
        // 修复前仅按 index 0 绑 $a（第二个 sink 漏检）；两个 sink 均应 PROVEN
        self::assertCount(1, $this->provenOnLine(11), '不可确定展开 may 绑定槽 0');
        self::assertCount(1, $this->provenOnLine(12), '不可确定展开 may 绑定槽 1（修复前漏检）');
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function provenOnLine(int $line): array
    {
        return array_values(array_filter($this->facts['findings'] ?? [], static function (array $f) use ($line): bool {
            return ($f['line'] ?? 0) === $line && ($f['verdict'] ?? '') === 'PROVEN';
        }));
    }
}
