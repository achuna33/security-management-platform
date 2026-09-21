<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;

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
            if (!self::isAcceptableProjectPath($projectPath)) {
                fwrite(STDERR, "Project path does not exist or is not a directory or zip/phar artifact: {$project}\n");
                return 2;
            }

            // M-P3 增量：--changed 相对路径列表（逗号分隔，可选）
            $changed = null;
            if (isset($options['changed']) && is_string($options['changed']) && $options['changed'] !== '') {
                $changed = array_values(array_filter(
                    array_map('trim', explode(',', $options['changed'])),
                    static fn(string $f): bool => $f !== ''
                ));
            }

            $candidateSinkMethods = null;
            if (isset($options['candidate-sinks'])
                && is_string($options['candidate-sinks'])
                && $options['candidate-sinks'] !== '') {
                $candidateSinkMethods = array_values(array_filter(
                    array_map('trim', explode(',', $options['candidate-sinks'])),
                    static fn(string $f): bool => $f !== ''
                ));
            }

            $maxCallDepth = null;
            if (isset($options['max-call-depth']) && is_numeric($options['max-call-depth'])) {
                $parsedDepth = (int) $options['max-call-depth'];
                if ($parsedDepth > 0) {
                    $maxCallDepth = $parsedDepth;
                }
            }

            // T-01 条件升档：--depth-escalation（无值 flag）
            $depthEscalation = isset($options['depth-escalation'])
                && !in_array($options['depth-escalation'], ['false', '0', ''], true);

            // 三期 M-Q0：--rule-pack <file>（JSON 文件；校验失败 fail-closed）
            $rulePack = null;
            if (isset($options['rule-pack']) && is_string($options['rule-pack'])) {
                $raw = @file_get_contents($options['rule-pack']);
                if ($raw === false) {
                    fwrite(STDERR, "Rule pack file not readable: {$options['rule-pack']}\n");
                    return 2;
                }
                $rulePack = $raw;
            }

            // 共享分析管线（与 bin/php-server HTTP 承载同源）
            $facts = (new AnalysisPipeline())->run(
                $projectPath,
                (string) ($options['framework'] ?? 'auto'),
                $changed,
                $rulePack,
                $candidateSinkMethods,
                $maxCallDepth,
                $depthEscalation
            );

            $json = json_encode($facts, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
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
        return "Usage: php bin/php-analyze --project <dir|zip|phar> --output <facts.json> [--framework auto|laravel|thinkphp|symfony|yii|none] [--changed rel/path1.php,rel/path2.php] [--candidate-sinks logicalId1,logicalId2] [--max-call-depth N] [--depth-escalation] [--rule-pack pack.json]\n";
    }

    /** CLI 门闸：目录，或 .zip/.phar 文件（解压只发生在 AnalysisPipeline/ZipArtifactExtractor）。 */
    public static function isAcceptableProjectPath(string|false|null $resolved): bool
    {
        if (!is_string($resolved) || $resolved === '') {
            return false;
        }
        if (is_dir($resolved)) {
            return true;
        }
        return is_file($resolved) && self::isZipOrPharPath($resolved);
    }

    public static function isZipOrPharPath(string $path): bool
    {
        $lower = strtolower($path);
        return str_ends_with($lower, '.zip') || str_ends_with($lower, '.phar');
    }
}
