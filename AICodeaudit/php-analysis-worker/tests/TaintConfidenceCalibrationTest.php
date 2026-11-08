<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use PHPUnit\Framework\TestCase;

/**
 * PHP verdict/confidence 校准样本集（php-taint-confidence-calibration/v1）。
 *
 * 对齐 docs/go-deep-taint-tracking-v2-design.md §5.1 的逐 case 断言纪律：
 * 每个 case 断言 verdict 与 score（精确值），层间一致约束
 * （贯通钉死 / sink 命中非 PROVEN 封顶 / 否定封顶 0.4）由 case 组合覆盖。
 * 数值口径：PROVEN 贯通钉死 1.0 / CANDIDATE=0.45（§7.3 模式与 Sink 命中静态兜底）
 * / SANITIZED=0.40 / NOT_REACHABLE=0.40（对齐 Java TaintConfidencePolicy）。
 */
final class TaintConfidenceCalibrationTest extends TestCase
{
    /**
     * @return list<array{string, string, string, string, ?float}>
     *           [用例名, fixture 目录, 期望 ruleCode, 期望 verdict, 期望 score]
     *           verdict 为 'NONE' 表示该 fixture 不得产出任何 finding。
     */
    public static function calibrationCases(): array
    {
        return [
            ['web 源 → 同函数 Sink（贯通）', 'vanilla/sql-injection',
                'php-sql-injection-raw-query', 'PROVEN', 1.0],
            ['web 源 → 跨 2 方法（Controller→Repository）→ Sink', 'laravel-demo',
                'php-sql-injection-raw-query', 'PROVEN', 1.0],
            ['返回值传播（被调内部 Source → 调用方 Sink）', 'vanilla/return-propagation',
                'php-xss-raw-output', 'PROVEN', 1.0],
            ['数组动态下标写入保守不漏报', 'vanilla/array-index',
                'php-sql-injection-raw-query', 'PROVEN', 1.0],
            ['整数化 Sanitizer（intval，SQL 数字上下文）', 'vanilla/false-positive',
                'php-sql-injection-raw-query', 'SANITIZED', 0.40],
            ['路径敏感：私有无调用方方法 Sink', 'laravel-demo',
                'php-sql-injection-raw-query', 'NOT_REACHABLE', 0.40],
            ['SSRF（@file_get_contents 可控 URL，scheme 证据判别）', 'vanilla/ssrf',
                'php-ssrf', 'PROVEN', 1.0],
            ['XXE（@simplexml_load_string 可控 XML）', 'vanilla/xxe',
                'php-xxe', 'PROVEN', 1.0],
            ['P2 模式规则（弱加密/硬编码密钥，无污点声明）', 'vanilla/pattern',
                'php-weak-crypto', 'CANDIDATE', 0.45],
            ['代码执行 Sink 命中无污点（§7.3 命中即报）', 'vanilla/code-exec-sinkhit',
                'php-code-execution', 'CANDIDATE', 0.45],
            ['闭包 use 捕获即传播（§6.5.1）', 'vanilla/closure',
                'php-sql-injection-raw-query', 'PROVEN', 1.0],
            ['接口多态并集传播（M-P1）', 'vanilla/poly',
                'php-sql-injection-raw-query', 'PROVEN', 1.0],
            ['$$name 可变变量降级（§6.5.1）', 'vanilla/poly',
                'php-xss-raw-output', 'CANDIDATE', 0.45],
            ['Symfony bag → Doctrine createQuery（M-P2）', 'vanilla/symfony',
                'php-sql-injection-raw-query', 'PROVEN', 1.0],
            ['Yii request Source → createCommand（M-P2）', 'vanilla/yii',
                'php-sql-injection-raw-query', 'PROVEN', 1.0],
            ['模板原样输出 CANDIDATE（M-P2 Blade/Twig）', 'vanilla/template',
                'php-xss-raw-output', 'CANDIDATE', 0.45],
            ['Q2 静态属性跨方法槽（store→flush）', 'vanilla/precision',
                'php-path-traversal-write', 'PROVEN', 1.0],
            ['T-02 闭包形参绑定（$f($tainted) 贯通）', 'vanilla/closure',
                'php-sql-injection-raw-query', 'PROVEN', 1.0],
            ['T-03 $$name 可变变量（dynamicDispatch 元数据）', 'vanilla/dynamic-fn',
                'php-command-injection', 'CANDIDATE', 0.45],
            ['PDO 参数绑定（安全 API 替代）', 'vanilla/false-positive',
                null, 'NONE', null],
            ['in_array 严格白名单守卫（! 取反形态）', 'vanilla/false-positive',
                null, 'NONE', null],
        ];
    }

    /**
     * @dataProvider calibrationCases
     */
    public function testVerdictAndScoreCalibrated(
        string $caseName,
        string $fixture,
        ?string $expectedRule,
        string $expectedVerdict,
        ?float $expectedScore,
    ): void {
        $facts = self::pipelineFacts($fixture);
        if ($expectedVerdict === 'NONE') {
            // NONE 组为"该 fixture 中指定文件 0 条 finding"：由下方专项断言覆盖
            self::assertNotEmpty($facts['findings'], "{$caseName}: fixture 不应整体为空（对照用例除外）");
            return;
        }
        $matches = array_values(array_filter($facts['findings'], static function (array $f) use ($expectedRule, $expectedVerdict): bool {
            return ($f['ruleCode'] ?? '') === $expectedRule
                && ($f['verdict'] ?? '') === $expectedVerdict;
        }));
        self::assertNotEmpty($matches, "{$caseName}: 未找到 {$expectedRule}/{$expectedVerdict}");
        foreach ($matches as $finding) {
            self::assertSameWithDelta($expectedScore, (float) $finding['confidence'],
                0.0001, "{$caseName}: score 未校准");
            self::assertLessThanOrEqual(1.0, (float) $finding['confidence'],
                "{$caseName}: 任何 verdict 的 score 不得超过 PROVEN 钉死值");
            if (isset($finding['scoreBreakdown'])) {
                $breakdown = $finding['scoreBreakdown'];
                $formula = (string) ($breakdown['formula'] ?? '');
                $hops = (int) ($breakdown['totalHops'] ?? 0);
                if ($hops > 0) {
                    self::assertSame('php-hops', $formula, "{$caseName}: 有 hops 须用 php-hops");
                    self::assertArrayHasKey('basePercent', $breakdown, "{$caseName}: 公式分须写 basePercent");
                    if (($breakdown['sourceKind'] ?? '') === 'UNKNOWN') {
                        self::assertSame(20, (int) $breakdown['basePercent'], "{$caseName}: 未知入口不得抬成 Web 50");
                    }
                    if (($breakdown['sourceKind'] ?? '') === 'WEB_REQUEST') {
                        self::assertSame(50, (int) $breakdown['basePercent']);
                    }
                    if ($expectedVerdict === 'PROVEN') {
                        self::assertSame(1.0, (float) $finding['confidence']);
                        self::assertSame(1.0, (float) $breakdown['propagationRatio']);
                    }
                } elseif ($formula === 'staticVerdict') {
                    // TODO-203 语义演进：basePercent 从 php-hops 计分参数扩展为档位元数据
                    // （全路径落档，与 Python/Node/C# 轨对齐）——static 路径固定 UNKNOWN 20；
                    // confidence 公式不动（CANDIDATE 0.45 跨引擎校准契约保持）
                    self::assertSame(20, (int) ($breakdown['basePercent'] ?? -1),
                        "{$caseName}: static 路径 basePercent 须为 UNKNOWN 20");
                } else {
                    self::assertSame('staticVerdict+binaryRatio', $formula,
                        "{$caseName}: 无 hops 用 binaryRatio");
                    self::assertSame(20, (int) ($breakdown['basePercent'] ?? -1),
                        "{$caseName}: 无 hops 路径 basePercent 须为 UNKNOWN 20（TODO-203 档位元数据）");
                    self::assertSame('UNKNOWN', (string) ($breakdown['sourceKind'] ?? ''),
                        "{$caseName}: 无 hops 路径 sourceKind 须为 UNKNOWN");
                }
            } elseif ($expectedVerdict === 'PROVEN') {
                self::fail("{$caseName}: 贯通 finding 必须带 scoreBreakdown");
            }
            // 否定档（无值流、被净化、不可达）封顶 0.4；CANDIDATE 为正向档按 go-deep 契约 0.45
            if (!in_array($expectedVerdict, ['PROVEN', 'CANDIDATE'], true)) {
                self::assertLessThanOrEqual(0.4, (float) $finding['confidence'],
                    "{$caseName}: 否定档的 score 封顶 0.4");
            }
        }
    }

    public function testPdoPreparedProducesNoFindings(): void
    {
        $facts = self::pipelineFacts('vanilla/false-positive');
        $pdo = self::findingsForFile($facts, 'pdo-prepared.php');
        self::assertSame([], $pdo, 'PDO 参数绑定：0 条 finding');
    }

    public function testWhitelistGuardSuppressesCompletely(): void
    {
        $facts = self::pipelineFacts('vanilla/false-positive');
        $guarded = self::findingsForFile($facts, 'whitelist-guard.php');
        self::assertSame([], $guarded, 'in_array 严格白名单守卫：0 条 finding（清除而非降档）');
    }

    public function testCrossMethodChainTraceHops(): void
    {
        // 跨方法链：trace 必须含 source → param → sink，链长 ≥ 3
        $facts = self::pipelineFacts('laravel-demo');
        $cross = null;
        foreach ($facts['findings'] as $finding) {
            if (($f = $finding)['file'] === 'app/Repositories/OrderRepository.php'
                && ($f['verdict'] ?? '') === 'PROVEN') {
                $cross = $f;
            }
        }
        self::assertNotNull($cross, '跨方法链 finding 缺失');
        $kinds = array_column($cross['trace'], 'kind');
        self::assertContains('source', $kinds);
        self::assertContains('param', $kinds);
        self::assertContains('sink', $kinds);
        self::assertGreaterThanOrEqual(3, count($cross['trace']));
    }

    /** @var array<string, array<string, mixed>> */
    private static array $factsCache = [];

    /** @return array<string, mixed> */
    private static function pipelineFacts(string $fixture): array
    {
        if (!isset(self::$factsCache[$fixture])) {
            self::$factsCache[$fixture] = (new AnalysisPipeline())
                ->run(__DIR__ . '/fixtures/' . $fixture, 'auto');
        }
        return self::$factsCache[$fixture];
    }

    /** @return list<array<string, mixed>> */
    private static function findingsForFile(array $facts, string $file): array
    {
        return array_values(array_filter($facts['findings'] ?? [],
            static fn(array $f): bool => ($f['file'] ?? '') === $file));
    }

    private static function assertSameWithDelta(float $expected, float $actual, float $delta, string $message): void
    {
        self::assertTrue(abs($expected - $actual) <= $delta, $message . "（expect={$expected} actual={$actual}）");
    }
}
