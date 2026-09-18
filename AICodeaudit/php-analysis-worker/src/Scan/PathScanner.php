<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Scan;

final class PathScanner
{
    private const SKIP_DIRS = [
        '.git',
        '.idea',
        '.vscode',
        'node_modules',
        'vendor',
        'storage/framework/cache',
        'storage/framework/views',
        'storage/logs',
        'runtime/cache',
    ];

    /**
     * @return list<string>
     */
    public function collectPhpFiles(string $projectPath): array
    {
        $files = [];
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($projectPath, \FilesystemIterator::SKIP_DOTS),
                function (\SplFileInfo $current) use ($projectPath): bool {
                    if (!$current->isDir()) {
                        return true;
                    }
                    $relative = $this->relativePath($projectPath, $current->getPathname());
                    $segments = explode('/', $relative);
                    foreach (self::SKIP_DIRS as $skip) {
                        // 单段排除项（vendor 等）按任意路径段匹配：嵌套/子模块 vendor 同样排除
                        //（真实项目联调暴露：顶层包裹目录使根级 vendor 匹配失效，8k vendor 文件全进扫描）
                        if (!str_contains($skip, '/')) {
                            if (in_array($skip, $segments, true)) {
                                return false;
                            }
                            continue;
                        }
                        if ($relative === $skip || str_starts_with($relative, $skip . '/')) {
                            return false;
                        }
                    }
                    return true;
                }
            )
        );

        foreach ($iterator as $file) {
            if (!$file instanceof \SplFileInfo || !$file->isFile()) {
                continue;
            }
            if (strtolower($file->getExtension()) !== 'php') {
                continue;
            }
            // Blade 模板走专门通道（M-P2：raw 输出文本检测，不进 PHP 语义分析）
            if (str_ends_with(strtolower($file->getFilename()), '.blade.php')) {
                continue;
            }
            $files[] = $file->getPathname();
        }
        sort($files);
        return $files;
    }

    /**
     * 模板文件（M-P2）：Blade（.blade.php）与 Twig（.twig），供原样输出检测。
     * @return list<string>
     */
    public function collectTemplateFiles(string $projectPath): array
    {
        $files = [];
        // 与 PHP 收集同一 SKIP_DIRS 语义（真实 Laravel 实测：vendor 内框架自带
        // blade 模板 {!! !!} 数十条噪声——业务模板才是检测对象）
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($projectPath, \FilesystemIterator::SKIP_DOTS),
                function (\SplFileInfo $current) use ($projectPath): bool {
                    if (!$current->isDir()) {
                        return true;
                    }
                    $relative = $this->relativePath($projectPath, $current->getPathname());
                    $segments = explode('/', $relative);
                    foreach (self::SKIP_DIRS as $skip) {
                        if (!str_contains($skip, '/') && in_array($skip, $segments, true)) {
                            return false;
                        }
                    }
                    return true;
                }
            )
        );
        foreach ($iterator as $file) {
            if (!$file instanceof \SplFileInfo || !$file->isFile()) {
                continue;
            }
            $name = strtolower($file->getFilename());
            if (str_ends_with($name, '.blade.php') || str_ends_with($name, '.twig')) {
                $files[] = $file->getPathname();
            }
        }
        sort($files);
        return $files;
    }

    private function relativePath(string $root, string $path): string
    {
        $relative = ltrim(str_replace('\\', '/', substr($path, strlen($root))), '/');
        return $relative === '' ? '.' : $relative;
    }
}
