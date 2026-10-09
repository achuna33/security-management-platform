<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use AICodeaudit\PhpAnalysisWorker\Rule\RulePack;
use AICodeaudit\PhpAnalysisWorker\Taint\TaintRules;
use PHPUnit\Framework\TestCase;

/**
 * M1 安全语义知识库专项（php-sanitizer-semantics/v1）。
 *
 * 覆盖四类真实项目安全写法（buildadmin 对比扫描暴露的误报根因）：
 * - M1.1 参数绑定语义：SQL sink 只查文本实参位，绑定位带源产出 SANITIZED 证据行
 * - M1.2a preg_match 锚定白名单守卫（正向分支 / 守卫子句两形态）
 * - M1.2b realpath + str_starts_with 包含检查守卫（文件档降为 SANITIZED 证据）
 * - M1.4 RulePack sanitizers 段（fail-closed 校验 + 内置优先防降级）
 */
final class SanitizerSemanticsTest extends TestCase
{
    public function testBindParamPositionIsSanitizedNotProven(): void
    {
        $findings = self::findingsForFile(self::pipelineFacts(), 'bind-params.php');
        $proven = self::filter($findings, 'php-sql-injection-raw-query', 'PROVEN');
        $sanitized = self::filter($findings, 'php-sql-injection-raw-query', 'SANITIZED');

        self::assertCount(1, $proven, 'SQL 文本位拼接仍须 PROVEN（真实注入不漏报）');
        self::assertSame(8, $proven[0]['line']);
        self::assertSame('high', $proven[0]['severity']);
        self::assertCount(1, $sanitized, '绑定位带源须产出 1 条 SANITIZED 证据行');
        self::assertSame(7, $sanitized[0]['line']);
        self::assertContains('bind-param-position', (array) $sanitized[0]['sanitizers']);
    }

    public function testMysqliQuerySecondArgSemantic(): void
    {
        $findings = self::findingsForFile(self::pipelineFacts(), 'mysqli-second-arg.php');
        $proven = self::filter($findings, 'php-sql-injection-raw-query', 'PROVEN');
        $sanitized = self::filter($findings, 'php-sql-injection-raw-query', 'SANITIZED');

        self::assertCount(1, $proven, '只有文本位拼接（行 7）应 PROVEN');
        self::assertSame(7, $proven[0]['line']);
        self::assertCount(1, $sanitized, '链接位污点不触发 PROVEN；绑定数组带源 → SANITIZED');
        self::assertSame(8, $sanitized[0]['line']);
    }

    public function testPatternGuardClauseSanitizesAfterIf(): void
    {
        $findings = self::findingsForFile(self::pipelineFacts(), 'pattern-guard.php');
        $writes = self::filter($findings, 'php-path-traversal-write', 'PROVEN');
        $sanitized = self::filter($findings, 'php-path-traversal-write', 'SANITIZED');

        $sanitizedLines = array_column($sanitized, 'line');
        self::assertContains(13, $sanitizedLines, '守卫子句（!preg_match + error 终止）之后的使用应判净');
        self::assertContains(17, $sanitizedLines, '正向白名单分支内的使用应判净');
        foreach ($sanitized as $finding) {
            self::assertContains('preg_match-whitelist', (array) $finding['sanitizers']);
        }
        $provenLines = array_column($writes, 'line');
        self::assertContains(19, $provenLines, '分支外使用守卫不外溢，保持 PROVEN');
        self::assertNotContains(13, $provenLines);
        self::assertNotContains(17, $provenLines);
    }

    public function testRealpathContainmentSanitizesFileSink(): void
    {
        $findings = self::findingsForFile(self::pipelineFacts(), 'realpath-containment.php');
        $proven = self::filter($findings, 'php-path-traversal-write', 'PROVEN');

        self::assertSame([], $proven, 'realpath+str_starts_with 包含检查后不得 PROVEN');
        $sanitized = self::filter($findings, 'php-path-traversal-write', 'SANITIZED');
        self::assertNotEmpty($sanitized);
        foreach ($sanitized as $finding) {
            self::assertContains('realpath-containment', (array) $finding['sanitizers']);
        }
    }

    public function testLooseInArrayStringWhitelistGuards(): void
    {
        // M1.2d：两参 in_array + 全非数字字符串字面量白名单（15380 形态）→ 守卫后写固定路径不得 PROVEN
        $findings = self::findingsForFile(self::pipelineFacts(), 'in-array-loose-guard.php');
        self::assertSame([], self::filter($findings, 'php-path-traversal-write', 'PROVEN'),
            '两参字符串白名单守卫后的写入不应 PROVEN');
    }

    public function testHttpClientUrlPositionSemantic(): void
    {
        // M1.2e：request($method, $uri, $options) 只查 args[1]（URL 位）
        $findings = self::findingsForFile(self::pipelineFacts(), 'http-client-url.php');
        $proven = self::filter($findings, 'php-ssrf', 'PROVEN');
        $provenLines = array_column($proven, 'line');
        self::assertContains(14, $provenLines, 'URL 位带源保持 PROVEN');
        self::assertNotContains(9, $provenLines, '污点仅在 options.query 不得判 SSRF');
    }

    public function testDotNormalizeSanitizesCrossMethodPath(): void
    {
        // M1.2c：str_replace(['.','/','\\','_'], '/', $x) 点号归一（15378 形态）
        $findings = self::findingsForFile(self::pipelineFacts(), 'dot-normalize.php');
        self::assertSame([], self::filter($findings, 'php-path-traversal-write', 'PROVEN'),
            '点号归一后的跨方法路径写入不应 PROVEN');
    }

    public function testRulePackSanitizersSectionApplies(): void
    {
        $pack = json_encode([
            'version' => 1,
            'sanitizers' => [
                'app\\helper\\sanitizer::cleanSql' => 'numeric',
                'my_escape_cmd' => 'cmd',
            ],
        ], JSON_THROW_ON_ERROR);
        $result = RulePack::apply($pack);
        self::assertSame(2, $result['sanitizers']);
        self::assertSame('numeric', TaintRules::sanitizerContext('app\\Helper\\Sanitizer::cleanSql'));
        self::assertSame('cmd', TaintRules::sanitizerContext('my_escape_cmd'));
        RulePack::apply(null); // 复位 overlay，防跨用例泄漏
    }

    public function testRulePackSanitizersFailClosedOnInvalidContext(): void
    {
        $pack = json_encode([
            'version' => 1,
            'sanitizers' => ['my_func' => 'sql'],
        ], JSON_THROW_ON_ERROR);
        try {
            RulePack::apply($pack);
            self::fail('非法档位应整包拒绝');
        } catch (\InvalidArgumentException $e) {
            self::assertStringContainsString('档位非法', $e->getMessage());
        } finally {
            RulePack::apply(null);
        }
    }

    public function testRulePackSanitizersCannotOverrideBuiltin(): void
    {
        $pack = json_encode([
            'version' => 1,
            'sanitizers' => ['intval' => 'cmd'],
        ], JSON_THROW_ON_ERROR);
        $result = RulePack::apply($pack);
        self::assertSame(0, $result['sanitizers'], '内置键不可覆盖（intval 仍为 numeric）');
        self::assertSame('numeric', TaintRules::sanitizerContext('intval'));
        RulePack::apply(null);
    }

    /** @var array<string, mixed>|null */
    private static ?array $factsCache = null;

    /** @return array<string, mixed> */
    private static function pipelineFacts(): array
    {
        if (self::$factsCache === null) {
            self::$factsCache = (new AnalysisPipeline())
                ->run(__DIR__ . '/fixtures/sanitizer-semantics', 'auto');
        }
        return self::$factsCache;
    }

    /** @return list<array<string, mixed>> */
    private static function findingsForFile(array $facts, string $file): array
    {
        return array_values(array_filter($facts['findings'] ?? [],
            static fn(array $f): bool => ($f['file'] ?? '') === $file));
    }

    /** @return list<array<string, mixed>> */
    private static function filter(array $findings, string $ruleCode, string $verdict): array
    {
        return array_values(array_filter($findings, static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === $ruleCode && ($f['verdict'] ?? '') === $verdict));
    }
}
