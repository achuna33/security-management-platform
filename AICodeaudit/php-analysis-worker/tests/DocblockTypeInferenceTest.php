<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * P1/P2 回归：docblock 类型推断（类级 @property / 属性 @var / @return 局部变量）
 * 解析调用边；数组实参与全限定门面 sink 的值级 trace。
 */
final class DocblockTypeInferenceTest extends TestCase
{
    /**
     * @return array<string, mixed>
     */
    private function factsFor(string $fixtureAbs): array
    {
        $output = sys_get_temp_dir() . '/php-docblock-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            $fixtureAbs,
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败: ' . $fixtureAbs);
        return json_decode((string) file_get_contents($output), true);
    }

    /**
     * @param list<array<string, mixed>> $calls
     */
    private function assertEdgeResolved(array $calls, string $callerSuffix, string $calleeSuffix, string $toContains = ''): void
    {
        foreach ($calls as $call) {
            $caller = (string) ($call['callerLogicalId'] ?? '');
            $callee = (string) ($call['calleeLogicalId'] ?? '');
            if ($callee === '' || !str_contains($caller, $callerSuffix)) {
                continue;
            }
            if ($toContains !== '' && !str_contains((string) ($call['to'] ?? ''), $toContains)) {
                continue;
            }
            self::assertStringContainsString($calleeSuffix, $callee, '调用边解析到错误目标');
            return;
        }
        self::fail('调用边未解析: ' . $callerSuffix . ' -> ' . $calleeSuffix);
    }

    public function testClassLevelPropertyDocblockResolvesReceiver(): void
    {
        $facts = $this->factsFor(__DIR__ . '/fixtures/vanilla/cross-file/docblock-type-inference');
        // 类级 @property：$this->inventory->reserve() → InventoryService::reserve
        $this->assertEdgeResolved(
            $facts['calls'] ?? [],
            'OrderController.php#store',
            'InventoryService.php#reserve'
        );
    }

    public function testReturnDocblockResolvesLocalVarReceiver(): void
    {
        $facts = $this->factsFor(__DIR__ . '/fixtures/vanilla/cross-file/docblock-type-inference');
        // $svc = $this->makeService()（@return InventoryService）；$svc->audit() 解析
        $this->assertEdgeResolved(
            $facts['calls'] ?? [],
            'OrderController.php#store',
            'InventoryService.php#audit',
            '$svc->audit'
        );
    }

    public function testPropertyVarDocblockResolvesReceiver(): void
    {
        $facts = $this->factsFor(__DIR__ . '/fixtures/vanilla/cross-file/docblock-type-inference');
        // 属性声明 @var StockRepo：$this->repo->deduct() 解析
        $this->assertEdgeResolved(
            $facts['calls'] ?? [],
            'InventoryService.php#reserve',
            'StockRepo.php#deduct'
        );
    }

    public function testArraySinkArgumentTraceKeepsSourceStep(): void
    {
        $facts = $this->factsFor(__DIR__ . '/fixtures/vanilla/docblock-taint');
        $export = $this->provenAtLine($facts['findings'] ?? [], 'CrudController.php', 'export');
        $kinds = array_map(static fn(array $s): string => (string) ($s['kind'] ?? ''), $export['trace'] ?? []);
        self::assertContains('source', $kinds, '数组实参 trace 必须递归数组项找回 source 步: ' . json_encode($kinds));
        self::assertContains('sink', $kinds);
    }

    public function testFullyQualifiedFacadeStaticSinkMatches(): void
    {
        $facts = $this->factsFor(__DIR__ . '/fixtures/vanilla/docblock-taint');
        // \app\lib\Db::query 按 'db::query' 短类名回退命中 sink（此前 FQCN 形态静默漏检）
        $fq = $this->provenAtLine($facts['findings'] ?? [], 'CrudController.php', 'fqcnSink');
        $kinds = array_map(static fn(array $s): string => (string) ($s['kind'] ?? ''), $fq['trace'] ?? []);
        self::assertContains('source', $kinds);
        self::assertSame('php-sql-injection-raw-query', $fq['ruleCode']);
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return array<string, mixed>
     */
    private function provenAtLine(array $findings, string $fileSuffix, string $methodHint): array
    {
        foreach ($findings as $finding) {
            if (str_ends_with((string) ($finding['file'] ?? ''), $fileSuffix)
                && ($finding['verdict'] ?? '') === 'PROVEN') {
                return $finding;
            }
        }
        self::fail('未找到 PROVEN 检出: ' . $fileSuffix . '（' . $methodHint . '）');
        return [];
    }
}
