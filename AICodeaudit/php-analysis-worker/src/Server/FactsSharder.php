<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Server;

/**
 * facts v2 分片（M-P3③）：大项目 facts 按文件组分片，客户端逐片取回合并。
 *
 * 分片语义：symbols/calls/routes/findings/parseErrors 各行按 row['file'] 归入所属片
 * （文件在哪个片由「文件清单按序分组」决定；无 file 的行归第 0 片）；project/composer/
 * incremental 等标头每片携带（客户端取片 0 为准）；第 0 片另带 shards 元数据。
 * 小项目（文件数 ≤ targetShardFiles）不分片——返回 null，调用方保持 v1 单体。
 */
final class FactsSharder
{
    /** 每片目标文件数（防单响应/单片过大）。 */
    public function __construct(private readonly int $targetShardFiles = 100)
    {
    }

    /**
     * @param array<string, mixed> $facts 完整 php-facts 文档
     * @return list<array<string, mixed>>|null 分片列表（每片为部分 facts）；null = 不分片
     */
    public function shard(array $facts): ?array
    {
        $fileOrder = [];
        foreach (['symbols', 'calls', 'routes', 'findings', 'parseErrors'] as $section) {
            foreach ((array) ($facts[$section] ?? []) as $row) {
                $file = (string) ($row['file'] ?? '');
                if ($file !== '' && !isset($fileOrder[$file])) {
                    $fileOrder[$file] = true;
                }
            }
        }
        $files = array_keys($fileOrder);
        if (count($files) <= $this->targetShardFiles) {
            return null;
        }
        $groups = array_chunk($files, $this->targetShardFiles);
        $indexByFile = [];
        foreach ($groups as $i => $group) {
            foreach ($group as $file) {
                $indexByFile[$file] = $i;
            }
        }
        $count = count($groups);

        $shards = [];
        for ($i = 0; $i < $count; $i++) {
            $shards[$i] = [
                'schemaVersion' => (string) ($facts['schemaVersion'] ?? 'php-facts-v1'),
                'project' => $facts['project'] ?? [],
                'shardIndex' => $i,
                'shardCount' => $count,
                'symbols' => [],
                'routes' => [],
                'calls' => [],
                'findings' => [],
                'parseErrors' => [],
            ];
            if (isset($facts['incremental'])) {
                $shards[$i]['incremental'] = $facts['incremental'];
            }
        }
        foreach (['symbols', 'routes', 'calls', 'findings', 'parseErrors'] as $section) {
            foreach ((array) ($facts[$section] ?? []) as $row) {
                $file = (string) ($row['file'] ?? '');
                $idx = $file !== '' ? ($indexByFile[$file] ?? 0) : 0;
                $shards[$idx][$section][] = $row;
            }
        }
        if (array_key_exists('businessRelationFacts', $facts)) { $shards[0]['businessRelationFacts'] = $facts['businessRelationFacts']; }
        $shards[0]['shardFiles'] = $count; // 客户端合并锚点（片 0 为标头权威）
        return $shards;
    }

    /**
     * 客户端合并（与 Java PhpAnalysisWorkerClient.mergeShards 同构，worker 侧测试自证用）。
     * @param list<array<string, mixed>> $shards
     * @return array<string, mixed>
     */
    public static function merge(array $shards): array
    {
        if ($shards === []) {
            throw new \InvalidArgumentException('分片列表不能为空');
        }
        usort($shards, static fn(array $a, array $b): int => ($a['shardIndex'] ?? -1) <=> ($b['shardIndex'] ?? -1));
        $expectedCount = (int) ($shards[0]['shardCount'] ?? 0);
        if ($expectedCount <= 0 || $expectedCount !== count($shards)) {
            throw new \InvalidArgumentException('分片总数不一致');
        }
        $schema = (string) ($shards[0]['schemaVersion'] ?? '');
        $project = $shards[0]['project'] ?? null;
        if ($schema === '' || !is_array($project)) {
            throw new \InvalidArgumentException('分片缺少统一标头');
        }
        $hasIncremental = array_key_exists('incremental', $shards[0]);
        foreach ($shards as $i => $shard) {
            if (array_key_exists('businessRelationFacts', $shard) && ($i !== 0 || !is_array($shard['businessRelationFacts']) || array_is_list($shard['businessRelationFacts']))) {
                throw new \InvalidArgumentException('业务事实只能由片0提供');
            }
            if ((int) ($shard['shardIndex'] ?? -1) !== $i
                || (int) ($shard['shardCount'] ?? 0) !== $expectedCount
                || (string) ($shard['schemaVersion'] ?? '') !== $schema
                || json_encode($shard['project'] ?? null) !== json_encode($project)
                || array_key_exists('incremental', $shard) !== $hasIncremental) {
                throw new \InvalidArgumentException('分片索引、总数或标头不一致');
            }
            foreach (['symbols', 'routes', 'calls', 'findings', 'parseErrors'] as $section) {
                if (isset($shard[$section]) && !is_array($shard[$section])) {
                    throw new \InvalidArgumentException('分片段不是数组: ' . $section);
                }
            }
        }
        $merged = [
            'schemaVersion' => $schema,
            'project' => $project,
            'symbols' => [],
            'routes' => [],
            'calls' => [],
            'findings' => [],
            'parseErrors' => [],
        ];
        if (isset($shards[0]['incremental'])) {
            $merged['incremental'] = $shards[0]['incremental'];
        }
        if (array_key_exists('businessRelationFacts', $shards[0])) { $merged['businessRelationFacts'] = $shards[0]['businessRelationFacts']; }
        foreach ($shards as $shard) {
            foreach (['symbols', 'routes', 'calls', 'findings', 'parseErrors'] as $section) {
                foreach ((array) ($shard[$section] ?? []) as $row) {
                    $merged[$section][] = $row;
                }
            }
        }
        return $merged;
    }
}
