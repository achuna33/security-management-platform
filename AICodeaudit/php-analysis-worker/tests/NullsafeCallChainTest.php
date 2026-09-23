<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * TODO-062 批次 A 回归：nullsafe 调用（?->）图侧边归一化。
 *
 * 修复前：AstFactExtractor 只处理 MethodCall（NullsafeMethodCall 非其子类），
 * 图侧丢边 → applyReachability 误判 isolated → PROVEN 被降 NOT_REACHABLE（静默漏报）。
 * ADR-1：nullsafe 在调用图层不存在——call 行 to 与同形普通调用逐字符一致（不带 ?）。
 */
final class NullsafeCallChainTest extends TestCase
{
    /**
     * @return array<string, mixed>
     */
    private function factsFor(string $fixtureRel): array
    {
        $project = __DIR__ . '/fixtures/vanilla/cross-file/' . $fixtureRel;
        $output = sys_get_temp_dir() . '/php-nullsafe-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            $project,
            '--output',
            $output,
            '--framework',
            'laravel',
        ]);
        self::assertSame(0, $code, 'worker 执行失败: ' . $fixtureRel);
        return json_decode((string) file_get_contents($output), true);
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    private function provenInFile(array $findings, string $fileSuffix): array
    {
        return array_values(array_filter($findings, static function (array $f) use ($fileSuffix): bool {
            return str_ends_with((string) ($f['file'] ?? ''), $fileSuffix)
                && ($f['verdict'] ?? '') === 'PROVEN';
        }));
    }

    /**
     * 攻击者视角：刻意以 ?-> 藏跨文件命令注入链，必须与 -> 版同等 PROVEN 且可达。
     */
    public function testNullsafeInstanceCallChainProven(): void
    {
        $facts = $this->factsFor('nullsafe-chain');
        $sink = $this->provenInFile($facts['findings'] ?? [], 'OrderService.php');
        self::assertCount(1, $sink, 'nullsafe 调用链 Sink 应 PROVEN（修复前被误降 NOT_REACHABLE）');
        self::assertSame('reachable', (string) ($sink[0]['entryReachStatus'] ?? ''), '可达性不应误判 isolated');
        $params = array_filter($sink[0]['trace'] ?? [], static fn(array $s): bool => ($s['kind'] ?? '') === 'param');
        self::assertNotEmpty($params, '污点应经 param 步跨文件传播');
        self::assertStringContainsString(
            'EntryController.php#store',
            (string) ($params[array_key_first($params)]['logicalId'] ?? '')
        );
    }

    /**
     * ADR-1：nullsafe call 行的 to 与同形普通调用一致（不带 ?），
     * 否则 SymbolIndexer 的 $this-> 解析正则与 receiver 文本匹配全部失配。
     */
    public function testNullsafeToFieldNormalized(): void
    {
        $facts = $this->factsFor('nullsafe-chain');
        $found = false;
        foreach (($facts['calls'] ?? []) as $call) {
            if ((string) ($call['from'] ?? '') !== 'App\\Controller\\EntryController::store') {
                continue;
            }
            if (str_ends_with((string) ($call['to'] ?? ''), '->run')) {
                $found = true;
                self::assertSame(
                    '$svc->run',
                    (string) $call['to'],
                    'to 必须与普通调用同形（不带 ?，ADR-1）'
                );
                self::assertNotSame('', (string) ($call['calleeLogicalId'] ?? ''), 'calleeLogicalId 必须解析到 OrderService::run');
                self::assertStringContainsString('OrderService.php#run', (string) ($call['calleeLogicalId'] ?? ''));
            }
        }
        self::assertTrue($found, 'nullsafe 调用边必须存在于 facts.calls');
    }

    /**
     * $this?-> 形态：to 归一 '$this->runQuery'，SymbolIndexer 类内解析（父类跨文件）可达。
     */
    public function testNullsafeThisCallResolvesParentMethod(): void
    {
        $facts = $this->factsFor('nullsafe-parent');
        $sink = $this->provenInFile($facts['findings'] ?? [], 'BaseController.php');
        self::assertCount(1, $sink, '$this?-> 父类方法链应 PROVEN');
        $found = false;
        foreach (($facts['calls'] ?? []) as $call) {
            if ((string) ($call['from'] ?? '') === 'App\\Controller\\EntryController::store'
                && ($call['kind'] ?? '') === 'instance') {
                $found = true;
                self::assertSame('$this->runQuery', (string) ($call['to'] ?? ''), '$this?-> 的 to 归一为 $this->runQuery');
                self::assertStringContainsString(
                    'BaseController.php#runQuery',
                    (string) ($call['calleeLogicalId'] ?? ''),
                    '$this?-> 应解析到跨文件父类方法'
                );
            }
        }
        self::assertTrue($found, '$this?-> 调用边必须存在于 facts.calls（修复前图侧丢边，仅靠 BaseController 入口兜底掩盖）');
    }
}
