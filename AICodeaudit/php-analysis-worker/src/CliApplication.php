<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker;

use AICodeaudit\PhpAnalysisWorker\Ast\AstFactExtractor;
use AICodeaudit\PhpAnalysisWorker\Framework\ProjectDetector;
use AICodeaudit\PhpAnalysisWorker\Scan\PathScanner;
use AICodeaudit\PhpAnalysisWorker\Schema\FactsDocument;

final class CliApplication
{
    public function run(array $argv): int
    {
        try {
            $options = $this->parseOptions($argv);
            $project = $options['project'] ?? null;
            $output = $options['output'] ?? null;
            if (!$project || !$output) {
                fwrite(STDERR, $this->usage());
                return 2;
            }

            $projectPath = realpath($project);
            if ($projectPath === false || !is_dir($projectPath)) {
                fwrite(STDERR, "Project path does not exist or is not a directory: {$project}\n");
                return 2;
            }

            $scanner = new PathScanner();
            $files = $scanner->collectPhpFiles($projectPath);
            $detector = new ProjectDetector();
            $projectInfo = $detector->detect($projectPath, $files, $options['framework'] ?? 'auto');

            $extractor = new AstFactExtractor($projectPath);
            $facts = new FactsDocument($projectInfo);
            foreach ($files as $file) {
                $extractor->extractInto($file, $facts);
            }

            $json = json_encode($facts->toArray(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
            if ($json === false) {
                throw new \RuntimeException('Failed to encode facts JSON');
            }

            $outputDir = dirname($output);
            if (!is_dir($outputDir) && !mkdir($outputDir, 0775, true) && !is_dir($outputDir)) {
                throw new \RuntimeException("Failed to create output directory: {$outputDir}");
            }
            file_put_contents($output, $json . "\n");
            return 0;
        } catch (\Throwable $e) {
            fwrite(STDERR, "php-analysis-worker failed: {$e->getMessage()}\n");
            return 1;
        }
    }

    private function parseOptions(array $argv): array
    {
        $options = [];
        for ($i = 1; $i < count($argv); $i++) {
            $arg = $argv[$i];
            if (strpos($arg, '--') !== 0) {
                continue;
            }
            $nameValue = substr($arg, 2);
            if (strpos($nameValue, '=') !== false) {
                [$name, $value] = explode('=', $nameValue, 2);
                $options[$name] = $value;
                continue;
            }
            $next = $argv[$i + 1] ?? null;
            if ($next !== null && strpos($next, '--') !== 0) {
                $options[$nameValue] = $next;
                $i++;
            } else {
                $options[$nameValue] = true;
            }
        }
        return $options;
    }

    private function usage(): string
    {
        return "Usage: php bin/php-analyze --project <dir> --output <facts.json> [--framework auto|laravel|thinkphp|symfony|yii|none]\n";
    }
}
