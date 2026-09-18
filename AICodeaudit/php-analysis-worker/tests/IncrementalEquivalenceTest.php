<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use PHPUnit\Framework\TestCase;

/**
 * M-P3 增量等价性：changedFiles 非空时，
 * - 变更文件 findings 与全量一致（含跨文件调用方闭包：污点源在未变更 caller）；
 * - 未变更文件 findings 不产出（平台侧复用基线）；
 * - 符号/调用图仍全量（增量不缩水图契约）。
 */
final class IncrementalEquivalenceTest extends TestCase
{
    private const FIXTURE = 'incremental';

    public function testChangedFileFindingsEquivalentToFull(): void
    {
        $full = (new AnalysisPipeline())->run(self::fixturePath(), 'auto');
        $inc = (new AnalysisPipeline())->run(self::fixturePath(), 'auto', ['changed.php']);

        $fullChanged = self::findingsForFile($full, 'changed.php');
        $incChanged = self::findingsForFile($inc, 'changed.php');
        self::assertNotEmpty($fullChanged, 'fixture 前置：全量应命中 changed.php sink');
        self::assertCount(count($fullChanged), $incChanged, '变更文件 findings 数应与全量一致');
        foreach ($fullChanged as $i => $f) {
            self::assertSame($f['ruleCode'], $incChanged[$i]['ruleCode']);
            self::assertSame($f['verdict'], $incChanged[$i]['verdict']);
            self::assertSame($f['line'], $incChanged[$i]['line']);
        }
        // 调用方闭包：trace 含 caller 的 param 步（污点源在 caller.php 的 entry）
        $kinds = array_column($incChanged[0]['trace'], 'kind');
        self::assertContains('param', $kinds);
    }

    public function testUnchangedFilesExcludedAndGraphFull(): void
    {
        $inc = (new AnalysisPipeline())->run(self::fixturePath(), 'auto', ['changed.php']);
        self::assertSame([], self::findingsForFile($inc, 'unrelated.php'), '未变更无关文件不应产出 findings');
        self::assertArrayHasKey('incremental', $inc);
        self::assertSame('INCREMENTAL', $inc['incremental']['mode']);
        self::assertSame(1, $inc['incremental']['changedCount']);
        // M-P3③ 输出增量瘦身：符号段只含受影响闭包文件（changed + caller 闭包），
        // unrelated 不在（未变更段由平台复用基线图，不再全量回传）
        $files = array_unique(array_column($inc['symbols'], 'file'));
        sort($files);
        self::assertContains('caller.php', $files);
        self::assertContains('changed.php', $files);
        self::assertNotContains('unrelated.php', $files);
    }

    public function testIncrementalOtherFileKeepsItsOwnFinding(): void
    {
        $inc = (new AnalysisPipeline())->run(self::fixturePath(), 'auto', ['unrelated.php']);
        $hits = self::findingsForFile($inc, 'unrelated.php');
        self::assertNotEmpty($hits, 'unrelated.php 自身污点链应在增量下命中');
        self::assertSame([], self::findingsForFile($inc, 'changed.php'));
    }

    private static function fixturePath(): string
    {
        return __DIR__ . '/fixtures/' . self::FIXTURE;
    }

    /** @return list<array<string, mixed>> */
    private static function findingsForFile(array $facts, string $file): array
    {
        return array_values(array_filter($facts['findings'] ?? [],
            static fn(array $f): bool => ($f['file'] ?? '') === $file));
    }
}
