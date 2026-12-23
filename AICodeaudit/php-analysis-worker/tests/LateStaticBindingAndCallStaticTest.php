<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use AICodeaudit\PhpAnalysisWorker\Ast\AstFactExtractor;
use AICodeaudit\PhpAnalysisWorker\Schema\FactsDocument;
use PHPUnit\Framework\TestCase;

/**
 * M-defect3/M-defect4 回归：static:: 晚静态绑定 may 并集与 __callStatic 兜底。
 *
 * 修复前：static::foo() 解析到定义类自身（漏检子类覆写）；未定义静态方法调用无兜底
 * （漏检 __callStatic 面）。修复后：LSB 与实例多态同口径（alternateCallees may 并集）；
 * 静态未命中 → 最近祖先 __callStatic，数据实参落第二形参。
 */
final class LateStaticBindingAndCallStaticTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $facts;

    protected function setUp(): void
    {
        $output = sys_get_temp_dir() . '/php-lsb-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            __DIR__ . '/fixtures/vanilla/lsb-static',
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败');
        $this->facts = json_decode((string) file_get_contents($output), true);
    }

    public function testLateStaticBindingIncludesSubclassOverride(): void
    {
        // 正例：Base::run 内 static::handle($_GET) → 子类 Child::handle 的 Sink 必须 PROVEN
        //（修复前只解析定义类 Base::handle，漏检）
        $childSink = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['logicalId'] ?? '') === 'php:Child.php#handle'
            && ($f['verdict'] ?? '') === 'PROVEN'));
        self::assertCount(1, $childSink, 'static:: 目标并集必须包含子类覆写（修复前漏检）');
    }

    public function testSelfDoesNotParticipateInLateStaticBinding(): void
    {
        // 负例：self:: 绑定定义类（非 LSB）——runSelf 的调用不得把 Child::handle 的
        // Sink 误报出来（Base::handle 无 Sink，Child 的 Sink 只能经 static:: 到达）
        $selfRuns = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['methodName'] ?? '') === 'runSelf'
            || (($f['logicalId'] ?? '') === 'php:Base.php#handle' && ($f['verdict'] ?? '') === 'PROVEN')));
        self::assertSame([], $selfRuns, 'self:: 不得触发 LSB 子类并集（防多态边误报）');
    }

    public function testLateStaticBindingTargetsArePolymorphic(): void
    {
        // 图侧：static:: 调用边解析为多目标（主目标 + alternateCallees 子类覆写）
        $edges = array_values(array_filter($this->facts['calls'] ?? [], static fn(array $c): bool =>
            ($c['to'] ?? '') === 'static::handle' || ($c['to'] ?? '') === 'static->handle' || str_ends_with((string) ($c['to'] ?? ''), 'static::handle')));
        self::assertNotEmpty($edges, 'static:: 调用应有图边');
        $poly = array_values(array_filter($edges, static fn(array $c): bool =>
            !empty($c['alternateCallees'])));
        self::assertNotEmpty($poly, 'static:: 调用边应为多目标（alternateCallees 含子类覆写）');
    }

    public function testSymbolIndexLsbTargetsUnion(): void
    {
        // 单元级：resolveLateStaticBindingTargets 主目标 + 子类覆写（定义类自身方法在前）
        $targets = $this->buildIndexTargets('lsb-static', 'App\\Base', 'handle');
        self::assertContains('php:Base.php#handle', $targets, '主目标：定义类实现');
        self::assertContains('php:Child.php#handle', $targets, '并集：子类覆写');
        self::assertSame('php:Base.php#handle', $targets[0], '主目标在前（与 resolveInstanceTargets 口径一致）');
    }

    /**
     * 按 fixture 构建 SymbolIndex 并解析（FactsDocument 自身实现 FactsSymbolsAccess）。
     * @return list<string>
     */
    private function buildIndexTargets(string $fixture, string $class, string $method): array
    {
        $projectPath = __DIR__ . '/fixtures/vanilla/' . $fixture;
        $facts = new FactsDocument(['framework' => 'NONE']);
        $extractor = new AstFactExtractor($projectPath);
        foreach ((new \AICodeaudit\PhpAnalysisWorker\Scan\PathScanner())->collectPhpFiles($projectPath) as $file) {
            $code = file_get_contents($file);
            if ($code === false) {
                continue;
            }
            $ast = \AICodeaudit\PhpAnalysisWorker\Ast\CompatiblePhpParser::create()->parse($code);
            if ($ast !== null) {
                $extractor->extractAstInto($extractor->relativePath($file), $ast, $facts);
            }
        }
        $index = (new \AICodeaudit\PhpAnalysisWorker\Symbol\SymbolIndexer())->build($facts);
        return $index->resolveLateStaticBindingTargets($class, $method);
    }

    public function testMagicCallStaticFallbackResolves(): void
    {
        // 单元级（__callStatic 兜底形态）：未定义静态方法 → __callStatic 兜底；
        // 亦覆盖 LSB 语义下的魔术回退（static::undefined 同触发）
        $targets = $this->buildIndexTargets('callstatic', 'Api', 'run');
        self::assertSame(['php:index.php#__callStatic'], $targets, '未定义静态方法 → __callStatic 兜底');
        self::assertSame([], $this->buildIndexTargets('lsb-static', 'App\\Base', 'undefinedMethod'),
            '无 __callStatic 时保持未解析（实例 __call 不兜静态调用）');
    }
}
