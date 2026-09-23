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
        $resolvedRoot = self::resolveThinkPhpRoot($projectPath);
        $signals = [];
        $composer = $this->readComposer($resolvedRoot);
        if ($composer !== null) {
            $signals[] = 'composer.json';
        }

        $framework = strtolower(trim($requestedFramework));
        if ($framework === '' || $framework === 'auto') {
            $framework = $this->detectFramework($resolvedRoot, $composer, $signals);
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
            'root' => $resolvedRoot,
        ];
    }

    /**
     * 嵌套 ThinkPHP 根。外层已是 TP 根则原样返回；否则看直接子目录，再下一层（zip 双层包裹）。
     */
    public static function resolveThinkPhpRoot(string $projectPath): string
    {
        $real = realpath($projectPath);
        if ($real === false || !is_dir($real)) {
            return $projectPath;
        }
        if (self::looksLikeThinkPhpRoot($real)) {
            return $real;
        }
        $hits = self::nestedThinkPhpHits($real, 1);
        if ($hits === []) {
            $hits = self::nestedThinkPhpHits($real, 2);
        }
        sort($hits);
        return $hits[0] ?? $real;
    }

    /**
     * @return list<string>
     */
    private static function nestedThinkPhpHits(string $real, int $depth): array
    {
        $hits = [];
        $entries = @scandir($real);
        if (!is_array($entries)) {
            return [];
        }
        foreach ($entries as $name) {
            if ($name === '.' || $name === '..' || str_starts_with($name, '.')) {
                continue;
            }
            $child = $real . DIRECTORY_SEPARATOR . $name;
            if (!is_dir($child)) {
                continue;
            }
            if ($depth === 1) {
                if (self::isNestedThinkPhpRoot($child)) {
                    $hits[] = $child;
                }
                continue;
            }
            foreach (self::nestedThinkPhpHits($child, $depth - 1) as $hit) {
                $hits[] = $hit;
            }
        }
        return $hits;
    }

    public static function looksLikeThinkPhpRoot(string $dir): bool
    {
        $composer = self::readComposerFile($dir);
        $requiresText = self::composerRequireText($composer);
        return is_file($dir . '/think')
            || is_dir($dir . '/application')
            || str_contains($requiresText, 'topthink/framework')
            || str_contains($requiresText, 'topthink/think');
    }

    public static function isNestedThinkPhpRoot(string $dir): bool
    {
        $hasAppOrThink = is_file($dir . '/think') || is_dir($dir . '/application');
        $composer = self::readComposerFile($dir);
        $hasCore = is_dir($dir . '/thinkphp')
            || str_contains(self::composerRequireText($composer), 'topthink/framework');
        return $hasAppOrThink && $hasCore;
    }

    /** @return array<string, mixed>|null */
    private static function readComposerFile(string $projectPath): ?array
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

    /** @param array<string, mixed>|null $composer */
    private static function composerRequireText(?array $composer): string
    {
        $requires = [];
        if ($composer !== null) {
            foreach (['require', 'require-dev'] as $section) {
                if (isset($composer[$section]) && is_array($composer[$section])) {
                    $requires = array_merge($requires, array_keys($composer[$section]));
                }
            }
        }
        return strtolower(implode("\n", $requires));
    }

    /**
     * @return array<string, mixed>|null
     */
    private function readComposer(string $projectPath): ?array
    {
        return self::readComposerFile($projectPath);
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
