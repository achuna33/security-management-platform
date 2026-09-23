<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use AICodeaudit\PhpAnalysisWorker\Framework\ProjectDetector;
use AICodeaudit\PhpAnalysisWorker\Framework\ThinkPhpCveDetector;
use PHPUnit\Framework\TestCase;

final class ThinkPhpCveDetectorTest extends TestCase
{
    private const FIXTURE = __DIR__ . '/fixtures/thinkphp-cve-2018-20062';

    /** @var mixed */
    private $previousFlag;

    protected function setUp(): void
    {
        $this->previousFlag = getenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED');
        putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED');
    }

    protected function tearDown(): void
    {
        if ($this->previousFlag === false) {
            putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED');
        } else {
            putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=' . $this->previousFlag);
        }
    }

    public function testVulnerableSliceIsCandidateMedium(): void
    {
        $findings = (new ThinkPhpCveDetector())->detect(self::FIXTURE . '/vulnerable');
        self::assertCount(1, $findings);
        $hit = $findings[0];
        self::assertSame(ThinkPhpCveDetector::RULE_CODE, $hit['ruleCode']);
        self::assertSame('FRAMEWORK_RCE', $hit['type']);
        self::assertSame('PROVEN', $hit['verdict']);
        self::assertSame('high', $hit['severity']);
        self::assertEqualsWithDelta(1.0, $hit['confidence'], 0.001);
        self::assertStringContainsString('CVE-2018-20062', $hit['message']);
        self::assertSame('', $hit['logicalId']);
        self::assertSame('thinkphp/library/think/App.php', $hit['file']);
        self::assertArrayNotHasKey('cveIds', $hit);
        self::assertStringContainsString('controllerRegexAbsent=1', $hit['trace'][0]['expr']);
        self::assertSame('', $hit['trace'][0]['logicalId']);
    }

    public function testPatchedSliceReportsNothing(): void
    {
        self::assertSame([], (new ThinkPhpCveDetector())->detect(self::FIXTURE . '/patched'));
    }

    public function testNoComposerStillReports(): void
    {
        $findings = (new ThinkPhpCveDetector())->detect(self::FIXTURE . '/no-composer');
        self::assertCount(1, $findings);
        self::assertSame(ThinkPhpCveDetector::RULE_CODE, $findings[0]['ruleCode']);
    }

    public function testDualCorePrefersVulnerableEmbeddedTree(): void
    {
        $findings = (new ThinkPhpCveDetector())->detect(self::FIXTURE . '/dual-core');
        self::assertCount(1, $findings);
        self::assertStringContainsString('tree=thinkphp/library/think', $findings[0]['trace'][0]['expr']);
    }

    public function testSliceHasNoBusinessTaintRce(): void
    {
        putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=true');
        $facts = (new AnalysisPipeline())->run(self::FIXTURE . '/vulnerable', 'auto');
        $taintRce = array_values(array_filter($facts['findings'], static function (array $f): bool {
            $rule = (string) ($f['ruleCode'] ?? '');
            $file = (string) ($f['file'] ?? '');
            return str_starts_with($file, 'application/')
                && in_array($rule, ['php-command-injection', 'php-code-execution'], true);
        }));
        self::assertSame([], $taintRce);
        $sig = array_values(array_filter($facts['findings'], static fn(array $f): bool => ($f['ruleCode'] ?? '') === ThinkPhpCveDetector::RULE_CODE));
        self::assertCount(1, $sig);
    }

    public function testFlagOffSkipsSignatureInPipeline(): void
    {
        putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=false');
        $facts = (new AnalysisPipeline())->run(self::FIXTURE . '/vulnerable', 'auto');
        $sig = array_values(array_filter($facts['findings'], static fn(array $f): bool => ($f['ruleCode'] ?? '') === ThinkPhpCveDetector::RULE_CODE));
        self::assertCount(1, $sig);
        self::assertSame('CANDIDATE', $sig[0]['verdict']);
        self::assertSame('medium', $sig[0]['severity']);
    }

    public function testTwoLevelNestedRootIsThinkPhpAndReportsCve(): void
    {
        putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=true');
        $outer = self::FIXTURE . '/two-level-wrap';
        self::assertFalse(ProjectDetector::looksLikeThinkPhpRoot($outer));
        $resolved = ProjectDetector::resolveThinkPhpRoot($outer);
        self::assertNotFalse(realpath($outer . '/outer/tp5-lab'));
        self::assertSame(realpath($outer . '/outer/tp5-lab'), $resolved);

        $facts = (new AnalysisPipeline())->run($outer, 'auto');
        self::assertSame('THINKPHP', $facts['project']['framework']);
        $sig = array_values(array_filter($facts['findings'], static fn(array $f): bool => ($f['ruleCode'] ?? '') === ThinkPhpCveDetector::RULE_CODE));
        self::assertCount(1, $sig);
        self::assertSame('PROVEN', $sig[0]['verdict']);
    }

    public function testNestedRootGoesThroughPipeline(): void
    {
        $outer = self::FIXTURE . '/nested-root';
        self::assertFalse(ProjectDetector::looksLikeThinkPhpRoot($outer));
        self::assertSame(
            realpath($outer . '/tp5-lab'),
            ProjectDetector::resolveThinkPhpRoot($outer)
        );

        putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=true');
        $facts = (new AnalysisPipeline())->run($outer, 'auto');
        self::assertSame('THINKPHP', $facts['project']['framework']);
        $sig = array_values(array_filter($facts['findings'], static fn(array $f): bool => ($f['ruleCode'] ?? '') === ThinkPhpCveDetector::RULE_CODE));
        self::assertCount(1, $sig);
        self::assertSame('thinkphp/library/think/App.php', $sig[0]['file']);
    }

    public function testFrameworkCveEnabledReadsEnv(): void
    {
        putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED');
        self::assertFalse(AnalysisPipeline::frameworkCveEnabled());
        putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=true');
        self::assertTrue(AnalysisPipeline::frameworkCveEnabled());
        putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=YES');
        self::assertTrue(AnalysisPipeline::frameworkCveEnabled());
        putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=0');
        self::assertFalse(AnalysisPipeline::frameworkCveEnabled());
    }
}
