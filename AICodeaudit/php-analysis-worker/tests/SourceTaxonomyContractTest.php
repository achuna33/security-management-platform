<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\Taint\TaintEngine;

use PHPUnit\Framework\TestCase;

/**
 * TODO-203 契约第二批：source-taxonomy-v1 契约一致性闸门（Java SourceTaxonomyContractTest
 * / Go taxonomy_test.go / Python test_taxonomy.py / Node pipeline.test.js 同款）——解析
 * contracts/source-taxonomy-v1/taxonomy.json 断言 TaintEngine::SOURCE_KIND_BASE_PERCENT
 * 一致，任一漂移即测试失败。PHP 支持档位：WEB_REQUEST/FILE_UPLOAD/DESERIALIZATION/UNKNOWN。
 *
 * 边界声明：confidence 公式不动——CANDIDATE 0.45 是跨引擎校准契约（TODO-060 go-deep
 * 契约，TaintConfidenceCalibrationTest 锁定），basePercent 的职责是档位风险刻度落档
 * （scoreBreakdown），不是重写置信度公式。
 */
final class SourceTaxonomyContractTest extends TestCase
{
    /** @return array<string, int> */
    private static function contractKinds(): array
    {
        $path = dirname(__DIR__, 2) . '/contracts/source-taxonomy-v1/taxonomy.json';
        self::assertFileExists($path, '契约文件缺失: ' . $path);
        $contract = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
        $kinds = [];
        foreach ($contract['kinds'] as $kind) {
            $kinds[$kind['name']] = (int) $kind['basePercent'];
        }
        return $kinds;
    }

    public function testBasePercentMatchesContract(): void
    {
        $contract = self::contractKinds();
        $expected = [
            'WEB_REQUEST' => $contract['WEB_REQUEST'],
            'FILE_UPLOAD' => $contract['FILE_UPLOAD'],
            'DESERIALIZATION' => $contract['DESERIALIZATION'],
            'UNKNOWN' => $contract['UNKNOWN'],
        ];
        self::assertSame($expected, TaintEngine::SOURCE_KIND_BASE_PERCENT,
            'basePercent 刻度与契约漂移');
    }

    public function testUnknownKindFallsBackToContractUnknown(): void
    {
        $contract = self::contractKinds();
        self::assertSame($contract['UNKNOWN'], TaintEngine::basePercentFor('not-a-kind'),
            '未识别档必须回落契约 UNKNOWN 档刻度');
    }

    public function testNoAssumedKindWithoutCapping(): void
    {
        // PHP 无 ASSUMED_ALL_PARAMS 档（workerSupport 矩阵 assumedCap: n/a）——若未来引入
        // 该档必须同步实现 verdict 封顶 CANDIDATE（契约 verdictRules.assumedCap），本断言守护
        // 矩阵语义不被静默突破。
        self::assertArrayNotHasKey('ASSUMED_ALL_PARAMS', TaintEngine::SOURCE_KIND_BASE_PERCENT,
            '引入 ASSUMED_ALL_PARAMS 档必须同步实现 verdict 封顶 CANDIDATE（契约 verdictRules.assumedCap）');
    }
}
