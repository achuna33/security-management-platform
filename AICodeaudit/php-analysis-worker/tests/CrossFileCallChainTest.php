<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * 跨文件调用链专项回归：use 导入静态调用、短类名碰撞、构造注入多跳、父类方法、use function。
 */
final class CrossFileCallChainTest extends TestCase
{
    /**
     * @return array<string, mixed>
     */
    private function factsFor(string $fixtureRel): array
    {
        $project = __DIR__ . '/fixtures/vanilla/cross-file/' . $fixtureRel;
        $output = sys_get_temp_dir() . '/php-cross-file-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            $project,
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败: ' . $fixtureRel);
        return json_decode((string) file_get_contents($output), true);
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    private function provenInFile(array $findings, string $fileSuffix): array
    {
        return array_values(array_filter($findings, static function (array $f) use ($fileSuffix): bool {
            return str_ends_with((string) ($f['file'] ?? ''), $fileSuffix)
                && ($f['verdict'] ?? '') === 'PROVEN';
        }));
    }

    /**
     * @param list<array<string, mixed>> $calls
     */
    private function assertCallResolved(array $calls, string $callerSuffix, string $calleeSuffix): void
    {
        foreach ($calls as $call) {
            $caller = (string) ($call['callerLogicalId'] ?? '');
            $callee = (string) ($call['calleeLogicalId'] ?? '');
            if (!str_contains($caller, $callerSuffix) || $callee === '') {
                continue;
            }
            self::assertStringContainsString($calleeSuffix, $callee, 'calleeLogicalId 未解析到目标文件');
            return;
        }
        self::fail('未找到已解析的跨文件调用边: ' . $callerSuffix . ' -> ' . $calleeSuffix);
    }

    public function testUseImportStaticCallChain(): void
    {
        $facts = $this->factsFor('use-static-import');
        $this->assertCallResolved(
            $facts['calls'] ?? [],
            'OrderController.php#store',
            'GapRepo.php#persist'
        );
        $sink = $this->provenInFile($facts['findings'] ?? [], 'GapRepo.php');
        self::assertCount(1, $sink, 'Sink 应在 Repo 文件 PROVEN');
        $params = array_filter($sink[0]['trace'] ?? [], static fn(array $s): bool => ($s['kind'] ?? '') === 'param');
        self::assertNotEmpty($params);
        self::assertStringContainsString('OrderController.php#store', (string) ($params[array_key_first($params)]['logicalId'] ?? ''));
    }

    public function testShortClassNameCollisionUsesImport(): void
    {
        $facts = $this->factsFor('short-name-collision');
        $this->assertCallResolved(
            $facts['calls'] ?? [],
            'WebController.php#store',
            'app/Repo/GapRepo.php#persist'
        );
        self::assertCount(1, $this->provenInFile($facts['findings'] ?? [], 'Repo/GapRepo.php'));
        self::assertSame([], $this->provenInFile($facts['findings'] ?? [], 'Legacy/GapRepo.php'));
    }

    public function testConstructorInjectionMultiHop(): void
    {
        $facts = $this->factsFor('instance-di');
        self::assertCount(1, $this->provenInFile($facts['findings'] ?? [], 'OrderRepository.php'));
        $trace = $this->provenInFile($facts['findings'] ?? [], 'OrderRepository.php')[0]['trace'] ?? [];
        $paramSteps = array_values(array_filter($trace, static fn(array $s): bool => ($s['kind'] ?? '') === 'param'));
        self::assertGreaterThanOrEqual(2, count($paramSteps), 'Controller→Service→Repo 至少 2 个 param 步');
    }

    public function testParentMethodAcrossFiles(): void
    {
        $facts = $this->factsFor('parent-across-files');
        self::assertCount(1, $this->provenInFile($facts['findings'] ?? [], 'BaseController.php'));
        $this->assertCallResolved(
            $facts['calls'] ?? [],
            'ChildController.php#store',
            'BaseController.php#runQuery'
        );
    }

    public function testUseFunctionImport(): void
    {
        $facts = $this->factsFor('use-function');
        $this->assertCallResolved(
            $facts['calls'] ?? [],
            'ReportController.php#show',
            'helpers.php#runSql'
        );
        self::assertCount(1, $this->provenInFile($facts['findings'] ?? [], 'helpers.php'));
    }
}
