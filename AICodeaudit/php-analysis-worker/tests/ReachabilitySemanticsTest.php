<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use PHPUnit\Framework\TestCase;

/**
 * M2 可达性修复专项（php-reachability-semantics/v1）。
 *
 * - M2.1 内联 new 接收者：(new Terminal())->runDanger($x) 调用边解析成功——
 *   此前 receiverTypeHint/typeOfReceiver 无 New_ 分支，边丢失导致真 sink 被判 NOT_REACHABLE 丢弃
 * - M2.2 ThinkPHP 斜杠路由 action（'index/LabSvc/run'）：路由产入口——
 *   此前按 '@' 切分失败，非 *Controller 类的被路由方法不可达
 */
final class ReachabilitySemanticsTest extends TestCase
{
    public function testInlineNewReceiverEdgeResolves(): void
    {
        $findings = self::findingsForFile(self::pipelineFacts(), 'app/service/Terminal.php');
        $cmd = self::filter($findings, 'php-command-injection', 'PROVEN');
        self::assertNotEmpty($cmd, '(new Terminal())->runDanger($x) 调用边解析后 sink 须 PROVEN');
        foreach ($cmd as $finding) {
            self::assertSame('reachable', $finding['entryReachStatus'] ?? '');
            $entryIds = [];
            foreach ((array) ($finding['entryReach'] ?? []) as $chain) {
                foreach ((array) ($chain['nodes'] ?? []) as $node) {
                    $entryIds[] = (string) $node;
                }
            }
            self::assertContains('php:app/controller/Index.php#callTerminal', $entryIds,
                '入口应经 Index::callTerminal 的内联 new 调用边到达');
        }
    }

    public function testThinkPhpSlashRouteProducesEntry(): void
    {
        $findings = self::findingsForFile(self::pipelineFacts(), 'app/service/LabSvc.php');
        $sql = self::filter($findings, 'php-sql-injection-raw-query', 'PROVEN');
        self::assertNotEmpty($sql, '斜杠路由 action 解析后 LabSvc::run 须 PROVEN（此前 NOT_REACHABLE）');
        $routeEntries = [];
        foreach ((array) ($sql[0]['entryReach'] ?? []) as $chain) {
            if (($chain['entryType'] ?? '') === 'route') {
                $routeEntries[] = $chain;
            }
        }
        self::assertNotEmpty($routeEntries, '入口链须含 route 类型（来自 routes.php 的斜杠 action）');
    }

    /** @return array<string, string> 方法名 => authContext */
    private static function authContextsForFile(string $file, string $ruleCode): array
    {
        $map = [];
        foreach (self::findingsForFile(self::pipelineFacts(), $file) as $finding) {
            if (($finding['ruleCode'] ?? '') !== $ruleCode || ($finding['verdict'] ?? '') !== 'PROVEN') {
                continue;
            }
            foreach ((array) ($finding['entryReach'] ?? []) as $chain) {
                if (isset($chain['authContext'])) {
                    $map[(string) $chain['entryLogicalId']] = (string) $chain['authContext'];
                }
            }
        }
        return $map;
    }

    public function testEntryAuthContextAnnotated(): void
    {
        $contexts = self::authContextsForFile('app/controller/Open.php', 'php-command-injection')
            + self::authContextsForFile('app/controller/Open.php', 'php-path-traversal-write');

        self::assertSame('unauthenticated', $contexts['php:app/controller/Open.php#ping'] ?? null,
            'noNeedLogin 方法须标注 unauthenticated');
        self::assertSame('low_privilege', $contexts['php:app/controller/Open.php#area'] ?? null,
            'noNeedPermission 方法须标注 low_privilege');
        self::assertSame('privileged', $contexts['php:app/controller/Open.php#adminOnly'] ?? null,
            'isSuperAdmin 自查方法须标注 privileged');
        self::assertSame('authenticated',
            self::authContextsForFile('app/service/Terminal.php', 'php-command-injection')['php:app/controller/Index.php#callTerminal'] ?? null,
            '无旁路属性的方法默认 authenticated');
    }

    /** @var array<string, mixed>|null */
    private static ?array $factsCache = null;

    /** @return array<string, mixed> */
    private static function pipelineFacts(): array
    {
        if (self::$factsCache === null) {
            self::$factsCache = (new AnalysisPipeline())
                ->run(__DIR__ . '/fixtures/reachability-semantics', 'auto');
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
