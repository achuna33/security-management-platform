<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Framework;

final class ProjectDetector
{
    /**
     * @param list<string> $phpFiles
     * @return array<string, mixed>
     */
    public function detect(string $projectPath, array $phpFiles, string $requestedFramework = 'auto'): array
    {
        $signals = [];
        $composer = $this->readComposer($projectPath);
        if ($composer !== null) {
            $signals[] = 'composer.json';
        }

        $framework = strtolower(trim($requestedFramework));
        if ($framework === '' || $framework === 'auto') {
            $framework = $this->detectFramework($projectPath, $composer, $signals);
        }

        return [
            'language' => 'PHP',
            'framework' => strtoupper($framework ?: 'none'),
            'phpFileCount' => count($phpFiles),
            'composerPresent' => $composer !== null,
            'composer' => [
                'psr4' => $this->extractPsr4($composer),
            ],
            'signals' => $signals,
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function readComposer(string $projectPath): ?array
    {
        $path = $projectPath . DIRECTORY_SEPARATOR . 'composer.json';
        if (!is_file($path)) {
            return null;
        }
        $raw = file_get_contents($path);
        if ($raw === false) {
            return null;
        }
        $json = json_decode($raw, true);
        return is_array($json) ? $json : null;
    }

    /**
     * @param array<string, mixed>|null $composer
     * @param list<string> $signals
     */
    private function detectFramework(string $projectPath, ?array $composer, array &$signals): string
    {
        $requires = [];
        if ($composer !== null) {
            foreach (['require', 'require-dev'] as $section) {
                if (isset($composer[$section]) && is_array($composer[$section])) {
                    $requires = array_merge($requires, array_keys($composer[$section]));
                }
            }
        }
        $requiresText = strtolower(implode("\n", $requires));

        if (is_file($projectPath . '/artisan') || is_dir($projectPath . '/routes')
            || str_contains($requiresText, 'laravel/framework')) {
            $signals[] = 'laravel';
            return 'laravel';
        }
        if (is_file($projectPath . '/think') || is_dir($projectPath . '/application')
            || str_contains($requiresText, 'topthink/framework') || str_contains($requiresText, 'topthink/think')) {
            $signals[] = 'thinkphp';
            return 'thinkphp';
        }
        if (is_file($projectPath . '/symfony.lock') || is_file($projectPath . '/bin/console')
            || str_contains($requiresText, 'symfony/framework-bundle')) {
            $signals[] = 'symfony';
            return 'symfony';
        }
        if (is_file($projectPath . '/yii') || str_contains($requiresText, 'yiisoft/yii2')) {
            $signals[] = 'yii';
            return 'yii';
        }
        // CodeIgniter（M-P2）：CI4 spark CLI / system 目录 / composer 依赖（CI3 application/system）
        if (is_file($projectPath . '/spark') || is_dir($projectPath . '/system/CodeIgniter')
            || str_contains($requiresText, 'codeigniter4/framework')
            || str_contains($requiresText, 'codeigniter/framework')) {
            $signals[] = 'codeigniter';
            return 'codeigniter';
        }
        return 'none';
    }

    /**
     * @param array<string, mixed>|null $composer
     * @return array<string, string>
     */
    private function extractPsr4(?array $composer): array
    {
        if ($composer === null) {
            return [];
        }
        $autoload = $composer['autoload']['psr-4'] ?? [];
        if (!is_array($autoload)) {
            return [];
        }
        $result = [];
        foreach ($autoload as $prefix => $path) {
            if (is_string($path)) {
                $result[(string) $prefix] = $path;
            }
        }
        ksort($result);
        return $result;
    }
}
