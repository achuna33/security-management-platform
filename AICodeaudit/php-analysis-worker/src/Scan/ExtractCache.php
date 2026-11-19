<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Scan;

/**
 * extract 层文件缓存（M-P3③ 配套，增量全局 <30% 的路径）：
 * php -S 每请求进程独立、无进程内状态可依赖——缓存落盘，键 = 引擎版本 + 相对路径 + 内容哈希。
 * 命中时直接取该文件的 extractor rows（symbols/calls/routes/parseErrors），跳过 parse+extract；
 **AST 不缓存**（不可序列化），增量模式由 pipeline 只对受影响文件 parse AST。
 *
 * 目录形态：{cacheDir}/{engineVersion}/{sha256(relPath + ':' + contentHash)}.json
 * 环境变量 PHP_WORKER_CACHE_DIR 覆盖目录；PHP_WORKER_CACHE_MAX_FILES 上限（LRU 按 mtime 修剪，默认 20000）。
 */
final class ExtractCache
{
    /** TODO-065：nullsafe 边归一化改变 facts 布局（calls 增行）——版本 bump 使旧缓存整目录失效。 */
    public const ENGINE_VERSION = 'php-facts-engine-v8-laravel-authorization-budgets';

    private string $dir;
    private int $maxFiles;

    public function __construct(?string $dir = null, ?int $maxFiles = null)
    {
        $this->dir = rtrim($dir ?? (string) getenv('PHP_WORKER_CACHE_DIR'), '/');
        $this->maxFiles = $maxFiles ?? self::intEnv('PHP_WORKER_CACHE_MAX_FILES', 20000);
        if ($this->dir !== '') {
            $target = $this->dir . '/' . self::ENGINE_VERSION;
            if (!is_dir($target)) {
                @mkdir($target, 0775, true);
            }
        }
    }

    public function enabled(): bool
    {
        return $this->dir !== '' && is_dir($this->dir . '/' . self::ENGINE_VERSION);
    }

    /**
     * @return array<string, mixed>|null 命中的文件级 rows：{symbols, routes, calls, parseErrors}
     */
    public function get(string $relativePath, string $contentHash): ?array
    {
        if (!$this->enabled()) {
            return null;
        }
        $file = $this->pathOf($relativePath, $contentHash);
        if (!is_file($file)) {
            return null;
        }
        $decoded = json_decode((string) file_get_contents($file), true);
        return is_array($decoded) ? $decoded : null;
    }

    /** @param array<string, mixed> $rows */
    public function put(string $relativePath, string $contentHash, array $rows): void
    {
        if (!$this->enabled()) {
            return;
        }
        $file = $this->pathOf($relativePath, $contentHash);
        $tmp = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (@file_put_contents($tmp, json_encode($rows, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) !== false) {
            @rename($tmp, $file);
        }
        $this->trim();
    }

    private function pathOf(string $relativePath, string $contentHash): string
    {
        $key = hash('sha256', str_replace('\\', '/', $relativePath) . ':' . self::ENGINE_VERSION . ':' . $contentHash);
        return $this->dir . '/' . self::ENGINE_VERSION . '/' . $key . '.json';
    }

    /** 机会式 LRU 修剪（按 mtime），防缓存目录无限增长。 */
    private function trim(): void
    {
        if (random_int(0, 31) !== 0) { // ~3% 概率抽查，摊平开销
            return;
        }
        $files = glob($this->dir . '/' . self::ENGINE_VERSION . '/*.json') ?: [];
        if (count($files) <= $this->maxFiles) {
            return;
        }
        usort($files, static fn(string $a, string $b): int => filemtime($a) <=> filemtime($b));
        $remove = count($files) - $this->maxFiles;
        foreach (array_slice($files, 0, $remove) as $old) {
            @unlink($old);
        }
    }

    private static function intEnv(string $name, int $default): int
    {
        $raw = getenv($name);
        return ($raw !== false && $raw !== '' && ctype_digit($raw)) ? (int) $raw : $default;
    }
}
