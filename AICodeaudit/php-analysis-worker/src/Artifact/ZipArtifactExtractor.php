<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Artifact;

/**
 * zip 制品安全解压（对齐 go-analysis-worker：平台 uploads 的 artifactPath 为 .zip 制品，
 * worker 侧负责解压——真实项目 HTTP 联调 TODO-021 暴露的契约缺口）。
 *
 * 安全约束（执行方案 §14.3 防 Zip Slip，口径对齐 go worker 的跨平台安全测试）：
 * - 拒绝执行危险条目（`..` 段/绝对路径/盘符/反斜杠形态），跳过而非整体失败；
 * - 条目数与解压总大小上限（防解压炸弹）。
 */
final class ZipArtifactExtractor
{
    /** @var int 条目数上限（防解压炸弹；业务侧另有 PHP_WORKER_MAX_FILES 文件数截断） */
    private const MAX_ENTRIES = 50000;

    /** @var int 解压总大小上限（1 GiB） */
    private const MAX_TOTAL_BYTES = 1073741824;

    /**
     * zip/phar 则安全解压到临时目录并返回路径（含可能的单顶层包裹目录，由调用方按需下钻）；
     * 非归档（目录/普通文件）返回 null，由调用方按既有目录语义处理。
     * 仅用 ZipArchive 读条目，不 include phar、不走 phar 流包装器。
     *
     * @return string|null
     */
    public static function extractIfArchive(string $path): ?string
    {
        if (!self::isZipOrPharFile($path)) {
            return null;
        }
        if (!class_exists(\ZipArchive::class)) {
            throw new \RuntimeException('PHP Zip 扩展不可用，无法解压 zip/phar 制品: ' . $path);
        }
        $zip = new \ZipArchive();
        $opened = $zip->open($path, \ZipArchive::RDONLY);
        if ($opened !== true) {
            throw new \RuntimeException("zip 制品打开失败 (code={$opened}): " . basename($path));
        }
        $target = null;
        try {
            $entries = $zip->numFiles;
            if ($entries > self::MAX_ENTRIES) {
                throw new \RuntimeException("zip 条目数超上限 {$entries} > " . self::MAX_ENTRIES);
            }
            $target = sys_get_temp_dir() . '/php-worker-artifact-' . uniqid('', true);
            if (!mkdir($target, 0755, true) && !is_dir($target)) {
                throw new \RuntimeException('解压目录创建失败: ' . $target);
            }
            $total = 0;
            for ($i = 0; $i < $entries; $i++) {
                $name = (string) $zip->getNameIndex($i);
                if ($name === '' || str_ends_with($name, '/')) {
                    continue; // 目录条目：按需逐条建目录
                }
                if (!self::isSafeEntryName($name)) {
                    continue; // Zip Slip 形态：跳过该条目（对齐 go worker skip 语义）
                }
                $dest = $target . '/' . $name;
                $dir = dirname($dest);
                if (!is_dir($dir) && !mkdir($dir, 0755, true) && !is_dir($dir)) {
                    throw new \RuntimeException('解压子目录创建失败: ' . $dir);
                }
                $stream = $zip->getStream($name);
                if ($stream === false) {
                    continue;
                }
                $out = @fopen($dest, 'wb');
                if ($out === false) {
                    fclose($stream);
                    continue;
                }
                try {
                    while (!feof($stream)) {
                        $chunk = fread($stream, 262144);
                        if ($chunk === false || $chunk === '') {
                            break;
                        }
                        $total += strlen($chunk);
                        if ($total > self::MAX_TOTAL_BYTES) {
                            throw new \RuntimeException('zip 解压总大小超上限 ' . self::MAX_TOTAL_BYTES);
                        }
                        fwrite($out, $chunk);
                    }
                } finally {
                    fclose($stream);
                    fclose($out);
                }
            }
            return $target;
        } catch (\Throwable $e) {
            if (is_string($target) && is_dir($target)) {
                self::remove($target);
            }
            throw $e;
        } finally {
            $zip->close();
        }
    }

    public static function isZipOrPharFile(string $path): bool
    {
        if (!is_file($path)) {
            return false;
        }
        $lower = strtolower($path);
        return str_ends_with($lower, '.zip') || str_ends_with($lower, '.phar');
    }

    /**
     * zip 制品常带单顶层包裹目录（如 laravel-app/…）：下钻一层作为项目根，
     * 使 composer.json 等根标记与 vendor 顶层排除恢复平台约定语义。
     * 清理仍以解压根为目标（remove(解压根) 覆盖下钻子树）。
     */
    public static function singleRootDirectory(string $dir): string
    {
        $entries = @scandir($dir);
        if ($entries === false) {
            return $dir;
        }
        $entries = array_values(array_diff($entries, ['.', '..']));
        if (count($entries) !== 1) {
            return $dir;
        }
        $only = $dir . '/' . $entries[0];
        return is_dir($only) ? $only : $dir;
    }

    /** Zip Slip 防护：仅接受正斜杠相对路径；拒绝 `..` 段、绝对路径与 Windows 盘符/反斜杠形态。 */
    public static function isSafeEntryName(string $name): bool
    {
        if ($name === '.' || $name === '') {
            return false;
        }
        if (str_starts_with($name, '/') || str_starts_with($name, '\\')) {
            return false;
        }
        if (preg_match('~^[A-Za-z]:~', $name) === 1) {
            return false;
        }
        if (str_contains($name, '\\')) {
            return false;
        }
        foreach (explode('/', $name) as $segment) {
            if ($segment === '..') {
                return false;
            }
        }
        return true;
    }

    /** 递归删除解压临时目录（run 结束后清理）。 */
    public static function remove(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($items as $item) {
            if ($item->isDir() && !$item->isLink()) {
                rmdir($item->getPathname());
            } else {
                unlink($item->getPathname());
            }
        }
        rmdir($dir);
    }
}
