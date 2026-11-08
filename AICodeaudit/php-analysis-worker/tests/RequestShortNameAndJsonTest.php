<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use PHPUnit\Framework\TestCase;

/**
 * TODO-205/P2：Request 封装形态扩展——Laravel json() 直接调用（修复前漏判）与 $req 短名。
 *
 * 已知边界（登记遗留）：非 hops 路径产出的 finding 无 origin trace 步，taxonomyFromOrigin
 * 无从分类——档位退 UNKNOWN 20（召回不受影响）。档位修正需 trace 口径统一（独立立项）。
 */
final class RequestShortNameAndJsonTest extends TestCase
{
    public function testJsonDirectCallAndShortNameReachSink(): void
    {
        $facts = (new AnalysisPipeline())->run(__DIR__ . '/fixtures/cli-source', 'auto');
        $proven = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['verdict'] ?? '') === 'PROVEN' && (int) $f['line'] >= 23));
        // 两个形态各自独立 sink 行（p2probe 内两条 query）
        self::assertGreaterThanOrEqual(2, count($proven),
            'json() 直接调用与 $req 短名应各自检出: ' . json_encode(array_column($facts['findings'] ?? [], 'line')));
    }
}
