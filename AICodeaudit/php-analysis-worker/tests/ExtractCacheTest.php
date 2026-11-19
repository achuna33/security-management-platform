<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;
use PHPUnit\Framework\TestCase;

/**
 * extract 缓存（M-P3③ 配套）：二次 run（缓存命中）与首次结果等价；
 * 增量模式下未变更文件命中缓存（AST 仅受影响文件 parse）。
 */
final class ExtractCacheTest extends TestCase
{
    /**
     * TODO-065：facts 布局变更（nullsafe 边增行）必须 bump 引擎缓存版本，
     * 否则已部署环境增量扫描命中旧缓存、修复静默失效。断言锁定当前版本串，
     * 下次布局变更须同步修改此断言与常量（防漏 bump）。
     */
    public function testEngineVersionPinned(): void
    {
        self::assertSame('php-facts-engine-v8-laravel-authorization-budgets', \AICodeaudit\PhpAnalysisWorker\Scan\ExtractCache::ENGINE_VERSION);
    }

    public function testSecondRunWithCacheEquivalent(): void
    {
        $cacheDir = sys_get_temp_dir() . '/php-cache-test-' . uniqid('', true);
        mkdir($cacheDir, 0775, true);
        try {
            $fixture = __DIR__ . '/fixtures/vanilla/poly';
            putenv("PHP_WORKER_CACHE_DIR={$cacheDir}");
            $first = (new AnalysisPipeline())->run($fixture, 'auto');
            $second = (new AnalysisPipeline())->run($fixture, 'auto'); // 全量缓存命中
            foreach (['symbols', 'routes', 'calls', 'findings', 'parseErrors'] as $section) {
                self::assertSame(count($first[$section] ?? []), count($second[$section] ?? []),
                    "缓存二次 run {$section} 行数等价");
            }
            $key = static fn(array $f): string => ($f['ruleCode'] ?? '') . '|' . ($f['file'] ?? '') . '|' . ($f['line'] ?? '');
            $fa = array_map($key, $first['findings'] ?? []);
            $fb = array_map($key, $second['findings'] ?? []);
            sort($fa);
            sort($fb);
            self::assertSame($fa, $fb, '缓存二次 run findings 等价');
            // 缓存目录确有产出
            $cached = glob($cacheDir . '/*/*.json') ?: [];
            self::assertNotEmpty($cached);
        } finally {
            putenv('PHP_WORKER_CACHE_DIR=');
            foreach (glob($cacheDir . '/*/*.json') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($cacheDir . '/' . \AICodeaudit\PhpAnalysisWorker\Scan\ExtractCache::ENGINE_VERSION);
            @rmdir($cacheDir);
        }
    }

    public function testIncrementalSecondRunUsesCache(): void
    {
        $cacheDir = sys_get_temp_dir() . '/php-cache-inc-' . uniqid('', true);
        mkdir($cacheDir, 0775, true);
        try {
            $fixture = __DIR__ . '/fixtures/incremental';
            putenv("PHP_WORKER_CACHE_DIR={$cacheDir}");
            $full = (new AnalysisPipeline())->run($fixture, 'auto');
            $inc = (new AnalysisPipeline())->run($fixture, 'auto', ['changed.php']);
            $incChanged = array_values(array_filter($inc['findings'] ?? [],
                static fn(array $f): bool => ($f['file'] ?? '') === 'changed.php'));
            $fullChanged = array_values(array_filter($full['findings'] ?? [],
                static fn(array $f): bool => ($f['file'] ?? '') === 'changed.php'));
            self::assertCount(count($fullChanged), $incChanged, '缓存命中下增量结果与全量（变更文件）等价');
        } finally {
            putenv('PHP_WORKER_CACHE_DIR=');
            foreach (glob($cacheDir . '/*/*.json') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($cacheDir . '/' . \AICodeaudit\PhpAnalysisWorker\Scan\ExtractCache::ENGINE_VERSION);
            @rmdir($cacheDir);
        }
    }
}
