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
                    foreach (self::SKIP_DIRS as $skip) {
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
            $files[] = $file->getPathname();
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
