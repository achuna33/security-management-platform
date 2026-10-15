<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use PHPUnit\Framework\TestCase;

/**
 * TODO-138：Header 是一等 Web 输入源——taxonomyFromOrigin 回归。
 *
 * 修复前 $_SERVER['HTTP_*'] / getallheaders() / Symfony ->headers bag 不命中任何
 * WEB_REQUEST 关键词，落 UNKNOWN（base 20）；修复后 kind=WEB_REQUEST（base 50），
 * breakdown 新增 sourceCategory=HTTP_HEADER。
 */
final class HeaderSourceTaxonomyTest extends TestCase
{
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
    private static function provenFindings(array $facts, string $ruleCode): array
    {
        return array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === $ruleCode && ($f['verdict'] ?? '') === 'PROVEN'));
    }

    /** @param array<string, mixed> $finding */
    private static function assertWebRequestHeader(array $finding, string $case): void
    {
        $breakdown = $finding['scoreBreakdown'] ?? [];
        self::assertSame('WEB_REQUEST', $breakdown['sourceKind'] ?? null, "{$case}: sourceKind");
        self::assertSame(50, (int) ($breakdown['basePercent'] ?? 0), "{$case}: basePercent");
        self::assertSame('HTTP_HEADER', $breakdown['sourceCategory'] ?? null, "{$case}: sourceCategory");
    }

    public function testServerHttpHeaderSourceIsWebRequest(): void
    {
        $findings = self::provenFindings(self::pipelineFacts('vanilla/header-source'), 'php-sql-injection-raw-query');
        self::assertNotEmpty($findings, '$_SERVER[HTTP_X_TOKEN] 拼接 SQL 应产出 PROVEN');
        self::assertWebRequestHeader($findings[0], '$_SERVER HTTP_*');
    }

    public function testGetallheadersIsSourceAndHeaderCategory(): void
    {
        $findings = self::provenFindings(self::pipelineFacts('vanilla/header-source'), 'php-command-injection');
        self::assertNotEmpty($findings, 'getallheaders() 取值进 system() 应产出 PROVEN（新增 Source 函数）');
        self::assertWebRequestHeader($findings[0], 'getallheaders()');
    }

    public function testSymfonyHeadersBagIsWebRequest(): void
    {
        $findings = self::provenFindings(self::pipelineFacts('vanilla/header-source'), 'php-xss-raw-output');
        self::assertNotEmpty($findings, '->headers->get() 进 echo 应产出 PROVEN');
        self::assertWebRequestHeader($findings[0], 'Symfony headers bag');
    }

    public function testCookieCategoryAttached(): void
    {
        // 既有源（$_GET/$_COOKIE）细档：$_COOKIE → COOKIE，$_GET → HTTP_PARAMETER，
        // basePercent 档位不因细档引入漂移
        $facts = self::pipelineFacts('vanilla/sql-injection');
        $proven = self::provenFindings($facts, 'php-sql-injection-raw-query');
        self::assertNotEmpty($proven, '对照 fixture 未产出 PROVEN');
        self::assertSame('WEB_REQUEST', $proven[0]['scoreBreakdown']['sourceKind'] ?? null);
        self::assertSame('HTTP_PARAMETER', $proven[0]['scoreBreakdown']['sourceCategory'] ?? null);
    }
}
