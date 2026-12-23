<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use AICodeaudit\PhpAnalysisWorker\Symbol\VendorSymbolResolver;
use PHPUnit\Framework\TestCase;

/**
 * M-defect6 回归：vendor 按需符号解析（composer autoload 映射驱动的按需解析）。
 *
 * PathScanner 整目录跳过 vendor（历史决策保留）导致业务→框架链在边界截断。
 * 修复后：业务代码引用的未解析类/接口/trait/函数经 composer 映射定位定义文件，
 * 只解析被引用文件并登记进符号索引（行级 vendor=true）。
 * 红线锁定：vendor 文件永不产出 finding；无 composer 映射时不做任何额外扫描；
 * 开关可关（--vendor-symbols=0 / analyzerOptions.vendorSymbols=false）。
 */
final class VendorSymbolResolutionTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $facts;

    protected function setUp(): void
    {
        $this->facts = $this->cliFacts(__DIR__ . '/fixtures/vanilla/vendor-link');
    }

    public function testVendorSymbolsRegisteredFromComposerMaps(): void
    {
        // psr-4（Acme\Greeter/BaseGateway）+ classmap（Acme\Legacy）+ files（helpers）三类映射齐备
        $vendorFqcn = [];
        foreach (($this->facts['symbols'] ?? []) as $symbol) {
            if (!empty($symbol['vendor'])) {
                $vendorFqcn[(string) $symbol['fqcn']] = true;
            }
        }
        foreach (['Acme\\Greeter', 'Acme\\BaseGateway', 'Acme\\Legacy', 'Acme\\vendor_helper'] as $expected) {
            self::assertArrayHasKey($expected, $vendorFqcn, "vendor 符号应登记: {$expected}（含 psr-4/classmap/files 三类映射）");
        }
    }

    public function testBusinessCallEdgesResolveIntoVendor(): void
    {
        // 调用边：instance 形态 new + 调用 / 静态 classmap 类 / files 函数（短名调用）
        $calleeIds = [];
        foreach (($this->facts['calls'] ?? []) as $call) {
            $calleeIds[] = (string) ($call['calleeLogicalId'] ?? '');
        }
        self::assertContains('php:vendor/acme/lib/src/greeter.php#greet', $calleeIds,
            '业务 → vendor 实例调用边应解析到 vendor 定义（修复前断链）');
        self::assertContains('php:vendor/acme/lib/legacy.php#load', $calleeIds,
            '业务 → vendor classmap 类静态调用边应解析');
        self::assertContains('php:vendor/acme/lib/helpers.php#vendor_helper', $calleeIds,
            '业务 → vendor helpers 函数调用边应解析');
    }

    public function testVendorFilesNeverProduceFindings(): void
    {
        // 红线：vendor 文件永不产出 finding（vendor 内的 sink 不进污点分析）
        $vendorFindings = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            str_starts_with(str_replace('\\', '/', (string) ($f['file'] ?? '')), 'vendor/')));
        self::assertSame([], $vendorFindings, 'vendor 文件不得产出 finding');
    }

    public function testVendorSwitchOffKeepsOldBehavior(): void
    {
        // 开关关闭：vendor 符号/边不进 facts（保持整目录跳过的旧行为）
        $facts = $this->cliFacts(__DIR__ . '/fixtures/vanilla/vendor-link', ['--vendor-symbols=0']);
        foreach (($facts['symbols'] ?? []) as $symbol) {
            self::assertEmpty($symbol['vendor'] ?? false, '开关关闭时不得登记 vendor 符号');
        }
        $vendorEdges = array_values(array_filter($facts['calls'] ?? [], static fn(array $c): bool =>
            str_starts_with((string) ($c['calleeLogicalId'] ?? ''), 'php:vendor/')));
        self::assertSame([], $vendorEdges, '开关关闭时不得解析 vendor 调用边');
    }

    public function testNoComposerMapMeansNoExtraScan(): void
    {
        // 红线：无 composer autoload 映射（无 composer.json autoload 段、无 vendor/composer
        // dump）时——vendor 文件存在于磁盘也不做任何额外扫描
        $facts = $this->cliFacts(__DIR__ . '/fixtures/vanilla/vendor-link-no-map');
        foreach (($facts['symbols'] ?? []) as $symbol) {
            self::assertEmpty($symbol['vendor'] ?? false, '无映射时不得登记 vendor 符号');
        }
        $vendorEdges = array_values(array_filter($facts['calls'] ?? [], static fn(array $c): bool =>
            str_starts_with((string) ($c['calleeLogicalId'] ?? ''), 'php:vendor/')));
        self::assertSame([], $vendorEdges, '无映射时不得解析 vendor 调用边');
    }

    public function testResolverMapsOnMiniFixture(): void
    {
        // 单元级：三类映射表（psr-4 / classmap / files）的定位口径
        $root = __DIR__ . '/fixtures/vanilla/vendor-link';
        $resolver = new VendorSymbolResolver($root);
        self::assertTrue($resolver->available());
        self::assertStringEndsWith('vendor/acme/lib/src/Greeter.php', (string) $resolver->resolveClassFile('Acme\\Greeter'));
        self::assertStringEndsWith('vendor/acme/lib/legacy.php', (string) $resolver->resolveClassFile('Acme\\Legacy'));
        self::assertNull($resolver->resolveClassFile('Acme\\Missing'), '映射未命中返回 null');
        self::assertStringEndsWith('vendor/acme/lib/helpers.php', (string) $resolver->functionFiles()[0]);
    }

    public function testResolverUnavailableWithoutMaps(): void
    {
        $root = __DIR__ . '/fixtures/vanilla/vendor-link-no-map';
        $resolver = new VendorSymbolResolver($root);
        self::assertFalse($resolver->available(), '无 composer 映射时 available() = false（不做额外扫描）');
    }

    /**
     * @param list<string> $extra
     * @return array<string, mixed>
     */
    private function cliFacts(string $project, array $extra = []): array
    {
        $output = sys_get_temp_dir() . '/php-vendor-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run(array_merge([
            'php-analyze',
            '--project',
            $project,
            '--output',
            $output,
            '--framework',
            'none',
        ], $extra));
        self::assertSame(0, $code, 'worker 执行失败');
        $facts = json_decode((string) file_get_contents($output), true);
        self::assertIsArray($facts);
        return $facts;
    }
}
