<?php

declare(strict_types=1);

/**
 * PHP SAST 独立评测集测量执行器（§12.3/§16.2 口径；TODO-020）。
 *
 * 在 docker composer:2 内运行（挂载 php-analysis-worker 与 eval/php-sast）：
 *   php /eval/bin/eval-runner.php /eval/datasets /eval/reports [--strict]
 *
 * 输出 reports/latest.json + latest.md；--strict 模式下「样例数 ≥200 且指标达标」才退出 0
 * （样例未补齐前 CI 以普通模式跑，报告仅作过程参考）。
 */

use AICodeaudit\PhpAnalysisWorker\AnalysisPipeline;

require '/app/vendor/autoload.php';

const VERDICT_RANK = ['SANITIZED' => 1, 'PROVEN' => 2];

$datasetsDir = $argv[1] ?? null;
$reportsDir = $argv[2] ?? null;
$strict = in_array('--strict', $argv, true);
// 三期 M-Q0：--rule <ruleCode> 单规则黄金回归模式（只跑该规则的黄金样例，详见 tests/golden-rules.json）
$ruleOnly = null;
foreach ($argv as $i => $a) {
    if ($a === '--rule' && isset($argv[$i + 1])) {
        $ruleOnly = $argv[$i + 1];
        break;
    }
}
if ($ruleOnly !== null && is_file(__DIR__ . '/../../php-analysis-worker/tests/golden-rules.json')) {
    $manifest = json_decode((string) file_get_contents(__DIR__ . '/../../php-analysis-worker/tests/golden-rules.json'), true);
    $spec = $manifest['rules'][$ruleOnly] ?? null;
    if ($spec === null) {
        fwrite(STDERR, "unknown rule: {$ruleOnly}\n");
        exit(2);
    }
    $fixture = dirname(__DIR__, 2) . '/php-analysis-worker/tests/fixtures/' . $spec['fixture'];
    $facts = (new AICodeaudit\PhpAnalysisWorker\AnalysisPipeline())->run($fixture, 'auto');
    $hits = array_values(array_filter($facts['findings'] ?? [], fn($f) => ($f['file'] ?? '') === $spec['file']
        && ($f['ruleCode'] ?? '') === $ruleOnly && ($f['verdict'] ?? '') === $spec['expectVerdict']));
    printf("GOLDEN %s: %s (%d hit)\n", $ruleOnly, $hits !== [] ? 'PASS' : 'FAIL', count($hits));
    exit($hits !== [] ? 0 : 1);
}
if (!is_string($datasetsDir) || !is_string($reportsDir) || !is_dir($datasetsDir)) {
    fwrite(STDERR, "usage: eval-runner.php <datasetsDir> <reportsDir> [--strict]\n");
    exit(2);
}
@mkdir($reportsDir, 0775, true);

/** verdict 档位序：PROVEN(2) > SANITIZED(1) > 其它(0)。 */
function rank(string $verdict): int
{
    return VERDICT_RANK[strtoupper($verdict)] ?? 0;
}

$samples = [];
foreach (glob($datasetsDir . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
    $labelFile = $dir . '/label.json';
    if (!is_file($labelFile)) {
        continue;
    }
    $label = json_decode((string) file_get_contents($labelFile), true);
    if (!is_array($label) || !isset($label['sampleId'], $label['framework'], $label['category'], $label['expectedFindings'])) {
        fwrite(STDERR, "[eval] 非法标注，跳过: {$dir}\n");
        continue;
    }
    $samples[] = ['dir' => $dir, 'label' => $label];
}

$p0Total = 0;
$p0Hits = 0;
$safeTotal = 0;
$safeFalsePositives = 0;
// M6.1/TODO-101 双口径：按 label.source 分列（synthetic=合成基线 / realworld=真实项目）
$srcMetrics = [];
$parseOk = 0;
$counted = 0;
$rows = [];

foreach ($samples as $sample) {
    $label = $sample['label'];
    $id = (string) $label['sampleId'];
    $counts = (bool) ($label['countsTowardMetrics'] ?? false);
    $hint = in_array($label['framework'], ['laravel', 'thinkphp', 'symfony', 'yii'], true)
        ? (string) $label['framework'] : 'auto';
    try {
        $facts = (new AnalysisPipeline())->run($sample['dir'], $hint);
    } catch (Throwable $e) {
        fwrite(STDERR, "[eval] {$id} 执行失败: {$e->getMessage()}\n");
        continue;
    }
    $findings = is_array($facts['findings'] ?? null) ? $facts['findings'] : [];
    $parseErrors = is_array($facts['parseErrors'] ?? null) ? count($facts['parseErrors']) : 0;
    $srcKey = (string) ($label['source'] ?? 'synthetic');
    if (!isset($srcMetrics[$srcKey])) {
        $srcMetrics[$srcKey] = ['counted' => 0, 'p0Total' => 0, 'p0Hits' => 0,
            'safeTotal' => 0, 'safeFalsePositives' => 0];
    }

    $row = [
        'sampleId' => $id,
        'countsTowardMetrics' => $counts,
        'source' => (string) ($label['source'] ?? 'synthetic'),
        'category' => (string) $label['category'],
        'framework' => (string) $label['framework'],
        'parseErrors' => $parseErrors,
        'producedFindings' => count($findings),
        'expectedHits' => 0,
        'expectedTotal' => 0,
        'falsePositive' => false,
    ];

    foreach ((array) $label['expectedFindings'] as $expected) {
        $ruleCode = (string) ($expected['ruleCode'] ?? '');
        $minVerdict = strtoupper((string) ($expected['minVerdict'] ?? 'PROVEN'));
        $hit = false;
        foreach ($findings as $finding) {
            if (($finding['ruleCode'] ?? '') === $ruleCode
                && rank((string) ($finding['verdict'] ?? '')) >= rank($minVerdict)) {
                $hit = true;
                break;
            }
        }
        $row['expectedTotal']++;
        if ($hit) {
            $row['expectedHits']++;
        }
        if ($counts && !empty($expected['p0'])) {
            $p0Total++;
            $srcMetrics[$srcKey]['p0Total']++;
            if ($hit) {
                $p0Hits++;
                $srcMetrics[$srcKey]['p0Hits']++;
            }
        }
    }

    $isSafe = $row['expectedTotal'] === 0;
    if ($isSafe) {
        foreach ($findings as $finding) {
            if (strtoupper((string) ($finding['verdict'] ?? '')) === 'PROVEN') {
                $row['falsePositive'] = true;
                break;
            }
        }
        if ($counts) {
            $safeTotal++;
            $srcMetrics[$srcKey]['safeTotal']++;
            if ($row['falsePositive']) {
                $safeFalsePositives++;
                $srcMetrics[$srcKey]['safeFalsePositives']++;
            }
        }
    }
    if ($counts) {
        $counted++;
        $srcMetrics[$srcKey]['counted']++;
        if ($parseErrors === 0) {
            $parseOk++;
        }
    }
    $rows[] = $row;
}

$p0Recall = $p0Total > 0 ? $p0Hits / $p0Total : null;
$highFpRate = $safeTotal > 0 ? $safeFalsePositives / $safeTotal : null;
$parseRate = $counted > 0 ? $parseOk / $counted : null;
$verdict = $counted >= 200
    ? (($p0Recall !== null && $p0Recall >= 0.85
        && $highFpRate !== null && $highFpRate <= 0.20
        && $parseRate !== null && $parseRate >= 0.95) ? 'PASS' : 'FAIL')
    : 'UNDERPOPULATED';

$report = [
    'schemaVersion' => 'php-sast-eval-report/v1',
    'generatedAt' => date('c'),
    'metrics' => [
        'countedSamples' => $counted,
        'p0Recall' => $p0Recall,
        'highFalsePositiveRate' => $highFpRate,
        'parseSuccessRate' => $parseRate,
        'bySource' => array_map(static function (array $bucket): array {
            return [
                'countedSamples' => $bucket['counted'],
                'p0Recall' => $bucket['p0Total'] > 0 ? $bucket['p0Hits'] / $bucket['p0Total'] : null,
                'highFalsePositiveRate' => $bucket['safeTotal'] > 0
                    ? $bucket['safeFalsePositives'] / $bucket['safeTotal'] : null,
            ];
        }, $srcMetrics),
    ],
    'thresholds' => ['minSamples' => 200, 'p0Recall' => 0.85, 'highFpRate' => 0.20, 'parseRate' => 0.95],
    'verdict' => $verdict,
    'samples' => $rows,
];

file_put_contents($reportsDir . '/latest.json', json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");

$fmt = static fn (?float $v): string => $v === null ? '—' : sprintf('%.1f%%', $v * 100);
$md = "# PHP SAST 独立评测集报告\n\n"
    . "- 生成时间：{$report['generatedAt']}\n"
    . "- 计入口径样例：{$counted}（达标线 ≥200，不足时本报告仅作过程参考）\n"
    . "- P0 召回率：{$fmt($p0Recall)}（≥85%）\n"
    . "- HIGH 误报率：{$fmt($highFpRate)}（≤20%）\n"
    . "- 解析成功率：{$fmt($parseRate)}（≥95%）\n"
    . "- 判定：{$verdict}\n\n"
    . "| 样例 | 计入口径 | 类别 | 框架 | 期望命中 | 产出 | 误报 | 解析失败 |\n|---|---|---|---|---|---|---|---|\n";
foreach ($rows as $r) {
    $md .= sprintf("| %s | %s | %s | %s | %d/%d | %d | %s | %d |\n",
        $r['sampleId'], $r['countsTowardMetrics'] ? '是' : '否', $r['category'], $r['framework'],
        $r['expectedHits'], $r['expectedTotal'], $r['producedFindings'],
        $r['falsePositive'] ? '是' : '否', $r['parseErrors']);
}
file_put_contents($reportsDir . '/latest.md', $md);
echo $md;

exit($strict && $verdict !== 'PASS' ? 1 : 0);
