<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

final class CliApplicationTest extends TestCase
{
    public function testGeneratesLaravelFacts(): void
    {
        $project = __DIR__ . '/fixtures/laravel-demo';
        $output = sys_get_temp_dir() . '/php-facts-' . uniqid('', true) . '.json';

        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            $project,
            '--output',
            $output,
            '--framework',
            'auto',
        ]);

        self::assertSame(0, $code);
        self::assertFileExists($output);

        $facts = json_decode((string) file_get_contents($output), true);
        self::assertIsArray($facts);
        self::assertSame('php-facts-v1', $facts['schemaVersion']);
        self::assertSame('PHP', $facts['project']['language']);
        self::assertSame('LARAVEL', $facts['project']['framework']);
        self::assertSame(['App\\' => 'app/'], $facts['project']['composer']['psr4']);

        self::assertNotEmpty($facts['symbols']);
        self::assertTrue($this->containsSymbol($facts['symbols'], 'method', 'App\\Http\\Controllers\\UserController::show'));

        self::assertNotEmpty($facts['routes']);
        self::assertSame('/users/{id}', $facts['routes'][0]['uri']);
        self::assertSame('UserController@show', $facts['routes'][0]['action']);

        // TODO-062：480ff01 起 extractor 的 to 应用 use/namespace 限定（跨文件调用解析增强），
        // 断言锁定 use 限定名口径（原短名 'DB::select' 为漂移前旧口径）
        self::assertTrue($this->containsCall($facts['calls'], 'Illuminate\\Support\\Facades\\DB::select'));
        self::assertSame([], $facts['parseErrors']);
    }

    public function testAcceptsDirectoryProject(): void
    {
        $output = sys_get_temp_dir() . '/php-facts-dir-' . uniqid('', true) . '.json';
        try {
            $ran = self::runAnalyzeBinary(__DIR__ . '/fixtures/vanilla/sql-injection', $output);
            self::assertSame(0, $ran['code']);
            self::assertStringNotContainsString(
                'Project path does not exist or is not a directory',
                $ran['stderr']
            );
            self::assertFileExists($output);
        } finally {
            @unlink($output);
        }
    }

    public function testAcceptsZipArtifactAndCleansExtractDir(): void
    {
        $zip = self::tempArchiveFromFixture('zip');
        $output = sys_get_temp_dir() . '/php-facts-zip-' . uniqid('', true) . '.json';
        try {
            $ran = self::runAnalyzeBinary($zip, $output);
            self::assertSame(0, $ran['code']);
            self::assertStringNotContainsString(
                'Project path does not exist or is not a directory',
                $ran['stderr']
            );
            self::assertFileExists($output);
            $facts = json_decode((string) file_get_contents($output), true);
            self::assertIsArray($facts);
            self::assertNotEmpty($facts['findings'] ?? []);
        } finally {
            @unlink($zip);
            @unlink($output);
        }
        $leftover = glob(sys_get_temp_dir() . '/php-worker-artifact-*') ?: [];
        self::assertSame([], $leftover);
    }

    public function testAcceptsZipContainerPhar(): void
    {
        $phar = self::tempArchiveFromFixture('phar');
        $output = sys_get_temp_dir() . '/php-facts-phar-' . uniqid('', true) . '.json';
        try {
            $ran = self::runAnalyzeBinary($phar, $output);
            self::assertSame(0, $ran['code']);
            self::assertStringNotContainsString(
                'Project path does not exist or is not a directory',
                $ran['stderr']
            );
        } finally {
            @unlink($phar);
            @unlink($output);
        }
    }

    public function testMissingPathReturnsTwo(): void
    {
        $missing = sys_get_temp_dir() . '/php-worker-missing-' . uniqid('', true) . '.zip';
        $output = sys_get_temp_dir() . '/php-facts-missing-' . uniqid('', true) . '.json';
        $ran = self::runAnalyzeBinary($missing, $output);
        self::assertSame(2, $ran['code']);
        @unlink($output);
    }

    public function testThinkPhpCurlyStringOffsetDoesNotParseFail(): void
    {
        $project = __DIR__ . '/fixtures/thinkphp/curly-offset';
        $output = sys_get_temp_dir() . '/php-facts-curly-' . uniqid('', true) . '.json';
        try {
            $code = (new CliApplication())->run([
                'php-analyze',
                '--project',
                $project,
                '--output',
                $output,
                '--framework',
                'auto',
            ]);
            self::assertSame(0, $code);
            $facts = json_decode((string) file_get_contents($output), true);
            self::assertIsArray($facts);
            self::assertSame([], $facts['parseErrors']);
            self::assertTrue($this->containsSymbol(
                $facts['symbols'],
                'method',
                'think\\db\\Query::getTableSeq'
            ));
        // TODO-062：480ff01 起 extractor 的 to 应用 use/namespace 限定（跨文件调用解析增强），
        // 断言锁定 namespace 限定名口径（原短名 'mysqli_query' 为漂移前旧口径）
        self::assertTrue($this->containsCall($facts['calls'], 'think\\db\\mysqli_query'));
        } finally {
            @unlink($output);
        }
    }

    /**
     * @param list<array<string, mixed>> $symbols
     */
    private function containsSymbol(array $symbols, string $kind, string $fqcn): bool
    {
        foreach ($symbols as $symbol) {
            if (($symbol['kind'] ?? null) === $kind && ($symbol['fqcn'] ?? null) === $fqcn) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param list<array<string, mixed>> $calls
     */
    private function containsCall(array $calls, string $target): bool
    {
        foreach ($calls as $call) {
            if (($call['to'] ?? null) === $target) {
                return true;
            }
        }
        return false;
    }

    /** @return array{code: int, stderr: string} */
    private static function runAnalyzeBinary(string $project, string $output): array
    {
        $bin = dirname(__DIR__) . '/bin/php-analyze';
        $cmd = [
            PHP_BINARY,
            $bin,
            '--project',
            $project,
            '--output',
            $output,
        ];
        $spec = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = proc_open($cmd, $spec, $pipes, dirname(__DIR__));
        if (!is_resource($proc)) {
            throw new \RuntimeException('failed to start php-analyze');
        }
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);
        unset($stdout);
        return ['code' => $code, 'stderr' => (string) $stderr];
    }

    private static function tempArchiveFromFixture(string $extension): string
    {
        $path = tempnam(sys_get_temp_dir(), 'php-cli-artifact-') . '.' . $extension;
        $zip = new \ZipArchive();
        if ($zip->open($path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) !== true) {
            throw new \RuntimeException('测试归档创建失败');
        }
        $zip->addFromString(
            'vul/sqli/sqli.php',
            (string) file_get_contents(__DIR__ . '/fixtures/pikachu-mini/vul/sqli/sqli.php')
        );
        $zip->close();
        return $path;
    }
}
