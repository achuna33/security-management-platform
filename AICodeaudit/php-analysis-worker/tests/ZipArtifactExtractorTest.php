<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use AICodeaudit\PhpAnalysisWorker\Artifact\ZipArtifactExtractor;
use PHPUnit\Framework\TestCase;

/**
 * zip 制品安全解压（TODO-021 实机联调暴露的契约缺口：平台 artifactPath 为 .zip）。
 *
 * 覆盖：目录透传 / zip 全管线分析（findings 正常产出）/ Zip Slip 条目跳过 / 临时目录清理。
 */
final class ZipArtifactExtractorTest extends TestCase
{
    public function testReturnsNullForDirectoryInput(): void
    {
        self::assertNull(ZipArtifactExtractor::extractIfArchive(__DIR__));
    }

    public function testZipArtifactRunsFullPipelineWithFindings(): void
    {
        // 单顶层包裹目录（平台 zip 制品常见形态）应被剥壳：composer.json 等根标记恢复根语义
        $zip = self::tempZip([
            'project/composer.json' => '{"require":{"php":"^8.3"}}',
            'project/app/run.php' => "<?php\n// 污点链：\$_GET → SQL 拼接 → mysqli_query\n\$id = \$_GET['id'] ?? '1';\n\$sql = 'SELECT * FROM t WHERE id = ' . \$id;\nmysqli_query(\$link, \$sql);\n",
        ]);
        try {
            $facts = (new AnalysisPipeline())->run($zip, 'auto');
            self::assertSame('PHP', $facts['project']['language'] ?? null);
            // 剥壳后相对路径以 project/ 内部为根
            $proven = array_values(array_filter($facts['findings'] ?? [], static fn(array $f): bool =>
                ($f['file'] ?? '') === 'app/run.php' && ($f['verdict'] ?? '') === 'PROVEN'));
            self::assertNotEmpty($proven, 'zip 制品内污点链应产出 PROVEN finding');
            self::assertSame('php-sql-injection-raw-query', $proven[0]['ruleCode']);
        } finally {
            @unlink($zip);
        }
        // 解压临时目录已清理：sys_temp 下不应残留 php-worker-artifact-*
        $leftover = glob(sys_get_temp_dir() . '/php-worker-artifact-*');
        self::assertSame([], $leftover ?: []);
    }

    public function testPharArchiveIsExtracted(): void
    {
        $phar = self::tempZip([
            'ok.php' => '<?php echo "ok";',
        ], 'phar');
        try {
            $dir = ZipArtifactExtractor::extractIfArchive($phar);
            self::assertNotNull($dir);
            try {
                self::assertFileExists($dir . '/ok.php');
            } finally {
                ZipArtifactExtractor::remove($dir);
            }
        } finally {
            @unlink($phar);
        }
    }

    public function testNonArchiveFileReturnsNull(): void
    {
        $plain = tempnam(sys_get_temp_dir(), 'php-worker-plain-');
        self::assertNotFalse($plain);
        file_put_contents($plain, 'not an archive');
        try {
            self::assertNull(ZipArtifactExtractor::extractIfArchive($plain));
        } finally {
            @unlink($plain);
        }
    }

    public function testDamagedZipLeavesNoExtractDir(): void
    {
        $before = glob(sys_get_temp_dir() . '/php-worker-artifact-*') ?: [];
        $damaged = tempnam(sys_get_temp_dir(), 'php-worker-bad-') . '.zip';
        file_put_contents($damaged, 'this is not a zip');
        try {
            try {
                ZipArtifactExtractor::extractIfArchive($damaged);
                self::fail('damaged zip should throw');
            } catch (\RuntimeException $e) {
                self::assertStringContainsString('打开失败', $e->getMessage());
            }
            $after = glob(sys_get_temp_dir() . '/php-worker-artifact-*') ?: [];
            sort($before);
            sort($after);
            self::assertSame($before, $after);
        } finally {
            @unlink($damaged);
        }
    }

    public function testZipSlipEntriesAreSkippedNotExtracted(): void
    {
        $zip = self::tempZip([
            '../evil.php' => '<?php echo "slip";',
            'ok.php' => '<?php // normal',
        ]);
        try {
            $dir = ZipArtifactExtractor::extractIfArchive($zip);
            self::assertNotNull($dir);
            try {
                self::assertFileExists($dir . '/ok.php');
                self::assertFileDoesNotExist(dirname($dir) . '/evil.php');
                self::assertFileDoesNotExist($dir . '/../evil.php');
            } finally {
                ZipArtifactExtractor::remove($dir);
            }
        } finally {
            @unlink($zip);
        }
    }

    /** @return array<string, string> entry name => content */
    private static function tempZip(array $entries, string $extension = 'zip'): string
    {
        $path = tempnam(sys_get_temp_dir(), 'php-worker-ziptest-') . '.' . $extension;
        $zip = new \ZipArchive();
        if ($zip->open($path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) !== true) {
            throw new \RuntimeException('测试 zip 创建失败');
        }
        foreach ($entries as $name => $content) {
            $zip->addFromString($name, $content);
        }
        $zip->close();
        return $path;
    }
}
