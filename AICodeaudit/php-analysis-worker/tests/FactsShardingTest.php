<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use AICodeaudit\PhpAnalysisWorker\Server\FactsSharder;
use PHPUnit\Framework\TestCase;

/**
 * facts v2 分片（M-P3③）：按文件组分片 + 客户端合并与单体等价 + 小项目不分片。
 */
final class FactsShardingTest extends TestCase
{
    public function testSmallProjectNotSharded(): void
    {
        $facts = (new AnalysisPipeline())->run(__DIR__ . '/fixtures/vanilla/poly', 'auto');
        self::assertNull((new FactsSharder(100))->shard($facts));
    }

    public function testShardAndMergeEquivalentToMonolith(): void
    {
        // 合成 3 文件 × 每 1 文件一片（targetShardFiles=1 强制多片）
        $dir = sys_get_temp_dir() . '/php-shard-test-' . uniqid('', true);
        mkdir($dir, 0775, true);
        try {
            for ($i = 0; $i < 3; $i++) {
                file_put_contents("$dir/f$i.php", sprintf(
                    "<?php\nfunction sink%d() { \$v = \$_GET['v%d'] ?? ''; mysqli_query(\$l, 'SELECT ' . \$v); }\n",
                    $i, $i
                ));
            }
            $monolith = (new AnalysisPipeline())->run($dir, 'auto');
            $shards = (new FactsSharder(1))->shard($monolith);
            self::assertNotNull($shards);
            self::assertCount(3, $shards);
            foreach ($shards as $i => $shard) {
                self::assertSame($i, $shard['shardIndex']);
                self::assertSame(3, $shard['shardCount']);
            }
            $merged = FactsSharder::merge($shards);
            // 合并后与单体逐段等价（符号/调用/发现数量与键内容一致）
            foreach (['symbols', 'routes', 'calls', 'findings', 'parseErrors'] as $section) {
                self::assertSame(
                    count($monolith[$section] ?? []),
                    count($merged[$section] ?? []),
                    "section {$section} 行数不等"
                );
            }
            self::assertSame($monolith['project'], $merged['project']);
            $this->assertSameFindings($monolith, $merged);
        } finally {
            foreach (glob($dir . '/*.php') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($dir);
        }
    }

    /** @param array<string, mixed> $a @param array<string, mixed> $b */
    private function assertSameFindings(array $a, array $b): void
    {
        $key = static fn(array $f): string => ($f['ruleCode'] ?? '') . '|' . ($f['file'] ?? '') . '|' . ($f['line'] ?? '');
        $ka = array_map($key, $a['findings'] ?? []);
        $kb = array_map($key, $b['findings'] ?? []);
        sort($ka);
        sort($kb);
        self::assertSame($ka, $kb, '合并后 findings 键集与单体一致');
    }
}
