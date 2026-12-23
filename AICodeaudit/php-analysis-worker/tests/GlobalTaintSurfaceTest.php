<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

/**
 * M-defect2 回归：全局变量污点面。
 *
 * 修复前：SUPER_GLOBALS 无 globals/_env、walkStmt 无 Stmt\Global_ 分支、extract 不处理
 * ——`$g = $_GET['x']`（文件级）/`global $g`（跨函数读）/$GLOBALS 写穿透/extract($_GET)
 * 之后的未知变量读取全部无污点面（漏检）；$_ENV 落 UNKNOWN 档无 taxonomy 归类。
 * 修复后：文件级/全局级污点存储（上下文不敏感 may 语义）+ extract 作用域污染面 +
 * $_ENV 按 SERVER_META 档归类。负例锁定未跟踪全局键读取不引入误报。
 */
final class GlobalTaintSurfaceTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $facts;

    protected function setUp(): void
    {
        $output = sys_get_temp_dir() . '/php-globals-' . uniqid('', true) . '.json';
        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            __DIR__ . '/fixtures/vanilla/globals-taint',
            '--output',
            $output,
            '--framework',
            'none',
        ]);
        self::assertSame(0, $code, 'worker 执行失败');
        $this->facts = json_decode((string) file_get_contents($output), true);
    }

    public function testGlobalDeclaredVarWriteFlowsAcrossFunctions(): void
    {
        // 正例：bootstrap.php 顶层 $g = $_GET['x']（全局作用域写入）→ handlers.php
        // `global $g` 读 → sink PROVEN（修复前 0 finding 漏检）
        $hits = $this->provenByLogicalId('php:handlers.php#readGlobal');
        self::assertCount(1, $hits, 'global 声明读应拿到文件级写入污点（修复前漏检）');
    }

    public function testGlobalsWriteThroughFlowsAcrossFunctions(): void
    {
        // 正例：$GLOBALS['cfg'] = $_POST['v'] → 他函数 $GLOBALS['cfg'] 读 PROVEN
        $hits = $this->provenByLogicalId('php:handlers.php#readGlobalsKey');
        self::assertCount(1, $hits, '$GLOBALS 精确键写穿透应跨函数可见（修复前漏检）');
    }

    public function testExtractMarksUnknownVarReadsTainted(): void
    {
        // 正例：extract($_GET) 后作用域内未知变量读取按污点 may 处理
        $hits = $this->provenByLogicalId('php:handlers.php#readExtracted');
        self::assertCount(1, $hits, 'extract($_GET) 后未知变量读取应按污点处理（修复前漏检）');
    }

    public function testEnvSourceCategorizedServerMeta(): void
    {
        // 正例 + taxonomy：$_ENV 直读为 Source，且归类 SERVER_META 档（非 WEB 请求参数面）
        $hits = $this->provenByLogicalId('php:handlers.php#readEnv');
        self::assertCount(1, $hits, '$_ENV 应作为 Source 进入污点链（修复前漏检）');
        self::assertSame('SERVER_META', $hits[0]['scoreBreakdown']['sourceCategory'] ?? null,
            '$_ENV 的 taxonomy 细档应为 SERVER_META');
        self::assertSame('WEB_REQUEST', $hits[0]['scoreBreakdown']['sourceKind'] ?? null);
    }

    public function testUntrackedGlobalReadsStayClean(): void
    {
        // 负例：未写污点的 global 读与未跟踪 $GLOBALS 键读保持干净（不引入误报）
        self::assertSame([], $this->provenByLogicalId('php:handlers.php#readCleanGlobal'),
            '未被写污点的 global 读不得产 finding');
        self::assertSame([], $this->provenByLogicalId('php:handlers.php#readCleanGlobalsKey'),
            '未跟踪的 $GLOBALS 键读不得产 finding');
        // extract 污染面不作用于形参（形参符号表优先）
        $knownOnly = array_values(array_filter($this->facts['findings'] ?? [], static fn(array $f): bool =>
            ($f['logicalId'] ?? '') === 'php:handlers.php#readExtracted'
            && str_contains((string) ($f['message'] ?? ''), 'known')));
        self::assertSame([], $knownOnly, '形参不受 extract 污染面影响（负例由行级唯一性共同锁定）');
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function provenByLogicalId(string $logicalId): array
    {
        return array_values(array_filter($this->facts['findings'] ?? [], static function (array $f) use ($logicalId): bool {
            return ($f['logicalId'] ?? '') === $logicalId && ($f['verdict'] ?? '') === 'PROVEN';
        }));
    }
}
