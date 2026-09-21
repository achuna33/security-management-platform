<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use AICodeaudit\PhpAnalysisWorker\Rule\RulePack;
use PHPUnit\Framework\TestCase;

/**
 * 黄金样例（三期 M-Q0）：14 条内置规则每条必须有正例命中——
 * 规则包导入强校验与 eval-runner --rule 共用同一清单（tests/golden-rules.json）。
 */
final class GoldenRuleSamplesTest extends TestCase
{
    /** @var array<string, array<string, mixed>> */
    private static array $factsCache = [];

    public function testEveryBuiltinRuleHasGoldenSample(): void
    {
        $manifest = json_decode((string) file_get_contents(__DIR__ . '/golden-rules.json'), true);
        self::assertIsArray($manifest, 'golden-rules.json 必须可解析');
        $rules = $manifest['rules'] ?? [];
        // 与内置规则集对齐（TaintRules SINKS ∪ AST 层规则 ∪ Pattern/Config 规则）
        $builtin = [
            'php-sql-injection-raw-query', 'php-command-injection', 'php-code-execution',
            'php-file-inclusion', 'php-unserialize-tainted', 'php-xss-raw-output',
            'php-path-traversal-read', 'php-path-traversal-write', 'php-ssrf', 'php-xxe',
            'php-weak-crypto', 'php-hardcoded-secret', 'php-debug-enabled',
            'php-thinkphp-invokefunction-rce',
        ];
        self::assertSame([], array_values(array_diff($builtin, array_keys($rules))), '内置规则必须 100% 有黄金样例');

        foreach ($rules as $ruleCode => $spec) {
            $hits = self::findingsOf((string) $spec['fixture'], (string) $spec['file'], $ruleCode);
            self::assertNotEmpty(
                array_filter($hits, static fn(array $f): bool => ($f['verdict'] ?? '') === $spec['expectVerdict']),
                "规则 {$ruleCode} 黄金样例未命中：{$spec['fixture']}/{$spec['file']} 期望 {$spec['expectVerdict']}"
            );
        }
    }

    public function testRulePackCustomSinkZeroCodeActivation(): void
    {
        // 自定义 sink（MyDb::rawQuery）经规则包生效；内置 sink 不受影响；包卸载后失效
        $pack = json_encode([
            'version' => 1,
            'sinks' => [[
                'ruleCode' => 'acme-mydb-rawquery',
                'type' => 'SQL_INJECTION',
                'severity' => 'high',
                'targets' => ['mydb::rawquery', 'MyDB::RawQuery'],
            ]],
        ]);
        $withPack = (new AnalysisPipeline())
            ->run(__DIR__ . '/fixtures/vanilla/rulepack', 'auto', null, $pack);
        $proven = array_values(array_filter($withPack['findings'] ?? [], static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === 'acme-mydb-rawquery' && ($f['verdict'] ?? '') === 'PROVEN'));
        self::assertCount(1, $proven);
        self::assertSame('high', $proven[0]['severity']);

        // run 结束 overlay 已重置：不带包复跑不产出该规则（HTTP 常驻进程隔离验证）
        $withoutPack = (new AnalysisPipeline())
            ->run(__DIR__ . '/fixtures/vanilla/rulepack', 'auto');
        $leak = array_filter($withoutPack['findings'] ?? [], static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === 'acme-mydb-rawquery');
        self::assertSame([], $leak, '规则包 overlay 不得跨 run 泄漏');
    }

    public function testRulePackValidationFailClosed(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        RulePack::apply('{"sinks":[{"ruleCode":"x!!","type":"SQL","severity":"high","targets":["foo"]}]}');
    }

    public function testRulePackBuiltinOverrideRejected(): void
    {
        // 内置优先防降级：试图把 mysqli_query 降为 low —— 应用后 sinkFor 仍返回内置 high
        RulePack::apply(json_encode([
            'sinks' => [[
                'ruleCode' => 'downgrade-attack', 'type' => 'SQL_INJECTION', 'severity' => 'low',
                'targets' => ['mysqli_query'],
            ]],
        ]));
        $builtin = \AICodeaudit\PhpAnalysisWorker\Taint\TaintRules::sinkFor('mysqli_query');
        self::assertSame('high', $builtin['severity'] ?? null, '内置规则不得被规则包降级');
        RulePack::apply(null);
    }

    /** @return list<array<string, mixed>> */
    private static function findingsOf(string $fixture, string $file, string $ruleCode): array
    {
        if (!isset(self::$factsCache[$fixture])) {
            $prev = getenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED');
            putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=true');
            try {
                self::$factsCache[$fixture] = (new AnalysisPipeline())
                    ->run(__DIR__ . '/fixtures/' . $fixture, 'auto');
            } finally {
                if ($prev === false) {
                    putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED');
                } else {
                    putenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED=' . $prev);
                }
            }
        }
        return array_values(array_filter(self::$factsCache[$fixture]['findings'] ?? [], static fn(array $f): bool =>
            ($f['ruleCode'] ?? '') === $ruleCode && ($f['file'] ?? '') === $file));
    }
}
