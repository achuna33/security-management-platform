<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker;

use AICodeaudit\PhpAnalysisWorker\Artifact\ZipArtifactExtractor;
use AICodeaudit\PhpAnalysisWorker\Ast\AstFactExtractor;
use AICodeaudit\PhpAnalysisWorker\Framework\ProjectDetector;
use AICodeaudit\PhpAnalysisWorker\Pattern\PatternDetector;
use AICodeaudit\PhpAnalysisWorker\Scan\PathScanner;
use AICodeaudit\PhpAnalysisWorker\Schema\FactsDocument;
use AICodeaudit\PhpAnalysisWorker\Symbol\SymbolIndexer;
use AICodeaudit\PhpAnalysisWorker\Taint\TaintEngine;

/**
 * 共享分析管线：CLI（bin/php-analyze）与 HTTP server（bin/php-server）单一实现。
 *
 * 检测 → 资源限制（§14.4）→ AST 单次解析共享（§13）→ 符号索引（logicalId/调用解析）
 * → 污点引擎（跨方法参数传播 / 返回值 fixpoint / 数组下标敏感 / 路径敏感 NOT_REACHABLE）。
 */
final class AnalysisPipeline
{
    /** §14.4 资源限制默认值（env 可覆盖：PHP_WORKER_MAX_FILES / PHP_WORKER_MAX_FILE_BYTES）。 */
    public const DEFAULT_MAX_FILES = 20000;
    public const DEFAULT_MAX_FILE_BYTES = 2097152; // 2MB

    /**
     * @param string $frameworkHint auto|laravel|thinkphp|symfony|yii|none
     * @return array<string, mixed> php-facts-v1 全量文档（含 findings）
     */
    public function run(string $projectPath, string $frameworkHint = 'auto'): array
    {
        $real = realpath($projectPath);
        if ($real === false || (!is_dir($real) && !is_file($real))) {
            throw new \InvalidArgumentException("project path does not exist or is not a directory: {$projectPath}");
        }
        // zip 制品（平台 uploads 的 artifactPath 形态，对齐 go-analysis-worker 契约）：
        // 安全解压到临时目录，单顶层包裹目录下钻一层，分析结束以解压根递归清理
        $extracted = ZipArtifactExtractor::extractIfArchive($real);
        try {
            $projectDir = $extracted !== null
                ? ZipArtifactExtractor::singleRootDirectory($extracted)
                : $real;
            return $this->runDirectory($projectDir, $frameworkHint);
        } finally {
            if ($extracted !== null) {
                ZipArtifactExtractor::remove($extracted);
            }
        }
    }

    /**
     * @param string $frameworkHint auto|laravel|thinkphp|symfony|yii|none
     * @return array<string, mixed> php-facts-v1 全量文档（含 findings）
     */
    private function runDirectory(string $projectPath, string $frameworkHint = 'auto'): array
    {
        $real = realpath($projectPath);
        if ($real === false || !is_dir($real)) {
            throw new \InvalidArgumentException("project path does not exist or is not a directory: {$projectPath}");
        }
        $projectPath = $real;

        $scanner = new PathScanner();
        $files = $scanner->collectPhpFiles($projectPath);
        $projectInfo = (new ProjectDetector())->detect($projectPath, $files, $frameworkHint);

        $facts = new FactsDocument($projectInfo);
        $files = $this->applyResourceLimits($projectPath, $files, $facts);

        // §13 性能：单次解析共享——extractor 与污点引擎复用同一份 AST，消除双重 parse
        $parser = self::buildParser();
        $asts = [];
        $extractor = new AstFactExtractor($projectPath);
        foreach ($files as $file) {
            $relative = $extractor->relativePath($file);
            $code = file_get_contents($file);
            if ($code === false) {
                $facts->addParseError($relative, 'Failed to read file');
                $asts[$file] = [];
                continue;
            }
            try {
                $ast = $parser->parse($code);
                if ($ast !== null) {
                    $extractor->extractAstInto($relative, $ast, $facts);
                }
                $asts[$file] = $ast ?? [];
            } catch (\PhpParser\Error $e) {
                $facts->addParseError($relative, $e->getMessage(), $e->getStartLine());
                $asts[$file] = [];
            }
        }

        $index = (new SymbolIndexer())->build($facts);
        $taintEngine = new TaintEngine($index, $projectPath);
        foreach ($taintEngine->analyze($files, [
            'routes' => $facts->routes(),
            'calls' => $facts->calls(),
            'framework' => (string) ($projectInfo['framework'] ?? 'NONE'),
            'asts' => $asts,
        ]) as $finding) {
            $facts->addFinding($finding);
        }

        // P2 Pattern 规则（§7.3：php-weak-crypto / php-hardcoded-secret）
        // ——纯 AST 结构匹配（非文本正则主扫），CANDIDATE 0.45、severity=medium
        foreach ((new PatternDetector())->detect($asts, $projectPath) as $finding) {
            $facts->addFinding($finding);
        }

        return $facts->toArray();
    }

    /**
     * §14.4：文件数与单文件大小上限；超限不中断扫描，降级记录 parseErrors
     * （Java 侧 parseErrorCount>0 → completeness=PARTIAL）。
     *
     * @param list<string> $files 绝对路径（PathScanner 已排序）
     * @return list<string>
     */
    private function applyResourceLimits(string $projectPath, array $files, FactsDocument $facts): array
    {
        $maxFiles = self::intEnv('PHP_WORKER_MAX_FILES', self::DEFAULT_MAX_FILES);
        if ($maxFiles > 0 && count($files) > $maxFiles) {
            $skipped = count($files) - $maxFiles;
            $files = array_slice($files, 0, $maxFiles);
            $facts->addParseError('(scanner)',
                "PHP 文件数超过上限 {$maxFiles}，已截断（跳过 {$skipped} 个文件，结果可能不完整）");
        }
        $maxBytes = self::intEnv('PHP_WORKER_MAX_FILE_BYTES', self::DEFAULT_MAX_FILE_BYTES);
        if ($maxBytes > 0) {
            $root = rtrim(str_replace('\\', '/', $projectPath), '/');
            $kept = [];
            foreach ($files as $file) {
                $size = @filesize($file);
                if ($size !== false && $size > $maxBytes) {
                    $relative = ltrim(str_replace('\\', '/', $file), '/');
                    if (str_starts_with($relative, $root . '/')) {
                        $relative = substr($relative, strlen($root) + 1);
                    }
                    $facts->addParseError($relative,
                        "文件大小超过上限 {$maxBytes} 字节，跳过解析（结果可能不完整）");
                    continue;
                }
                $kept[] = $file;
            }
            $files = $kept;
        }
        return $files;
    }

    private static function intEnv(string $name, int $default): int
    {
        $raw = getenv($name);
        if ($raw === false || $raw === '' || !ctype_digit($raw)) {
            return $default;
        }
        return (int) $raw;
    }

    private static function buildParser(): \PhpParser\Parser
    {
        $factory = new \PhpParser\ParserFactory();
        return method_exists($factory, 'createForNewestSupportedVersion')
            ? $factory->createForNewestSupportedVersion()
            : $factory->create(\PhpParser\ParserFactory::PREFER_PHP7);
    }
}
