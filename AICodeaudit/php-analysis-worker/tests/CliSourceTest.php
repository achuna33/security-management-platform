<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use PHPUnit\Framework\TestCase;

/**
 * TODO-205/P1：CLI 输入源族——$argv（超全局）/ fgets(STDIN)（条件源）/ filter_input（函数源）。
 * 修复前 CLI 输入全缺（调研 §3.3-1）；负例 fgets($fh) 普通文件读不得当源。
 */
final class CliSourceTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function facts(): array
    {
        static $cache;
        return $cache ??= (new AnalysisPipeline())
            ->run(__DIR__ . '/fixtures/cli-source', 'auto');
    }

    public function testCliSourcesReachSinkAsProven(): void
    {
        $facts = self::facts();
        $lines = [];
        foreach ($facts['findings'] ?? [] as $f) {
            if (($f['verdict'] ?? '') === 'PROVEN' && str_contains($f['ruleCode'] ?? '', 'sql')) {
                $lines[] = (int) $f['line'];
            }
        }
        // 三条正例各自独立 sink（L8/L11/L14）必须在内；负例 L18（fgets($fh)）不得在内
        //（fixture 后续会追加其他批次的靶点行——包含式断言防脆）
        foreach ([8, 11, 14] as $expectedLine) {
            self::assertContains($expectedLine, $lines, 'CLI 正例行 L' . $expectedLine . ' 应 PROVEN: ' . json_encode($lines));
        }
        self::assertNotContains(18, $lines, 'fgets($fh) 普通文件读不得当 CLI 源: ' . json_encode($lines));
    }

    public function testPlainFileReadIsNotCliSource(): void
    {
        $facts = self::facts();
        foreach ($facts['findings'] ?? [] as $f) {
            if (($f['verdict'] ?? '') === 'PROVEN'
                && str_contains($f['message'] ?? '', 'fgets($fh')) {
                self::fail('fgets($fh) 普通文件读不得当 CLI 源: ' . json_encode($f));
            }
        }
        $this->expectNotToPerformAssertions();
    }
}
