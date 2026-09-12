<?php

declare(strict_types=1);

/**
 * PHP SAST 独立评测集生成器（TODO-020；OWASP Benchmark/Juliet 式程序化带标注基准）。
 *
 *   php generate-datasets.php <datasetsDir> [--clean]
 *
 * 确定性：固定 mt_srand 种子，重复运行产出一致（--clean 先清空 syn-*）。
 * 与回归 fixtures 不同源：变量名/包装形态/Sink 变体随机重组，不复制 fixtures 代码。
 * 跨方法样例采用静态服务类调用（与 laravel-demo 校准 fixture 同解析路径）。
 */

const SEED = 20260912;

/** 类别 => [贯通数, 安全数, 错档数, 规则码, 是否 P0] */
const PLAN = [
    'sql-injection'      => [40, 15, 15, 'php-sql-injection-raw-query', true],
    'command-injection'  => [20, 6, 6, 'php-command-injection', true],
    'xss'                => [20, 6, 6, 'php-xss-raw-output', true],
    'file-include'       => [12, 4, 4, 'php-file-inclusion', true],
    'deserialization'    => [14, 3, 3, 'php-unserialize-tainted', true],
    'code-execution'     => [10, 3, 3, 'php-code-execution', true],
    'unsafe-file-upload' => [6, 2, 2, 'php-path-traversal-write', false],
];
const SAFE_GENERAL = 10;

$datasetsDir = $argv[1] ?? null;
if (!is_string($datasetsDir) || !is_dir($datasetsDir)) {
    fwrite(STDERR, "usage: generate-datasets.php <datasetsDir> [--clean]\n");
    exit(2);
}
if (in_array('--clean', $argv, true)) {
    foreach (glob($datasetsDir . '/syn-*', GLOB_ONLYDIR) ?: [] as $dir) {
        foreach (glob($dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($dir);
    }
}
mt_srand(SEED);

function one(array $pool): string
{
    return $pool[mt_rand(0, count($pool) - 1)];
}

/** 源表达式（按框架）。返回 [expr, 控制器形参（laravel 用）] */
function sourceFor(string $framework): array
{
    if ($framework === 'laravel') {
        $m = one(['input', 'get', 'query']);
        $k = one(['id', 'key', 'q', 'name', 'uid', 'keyword']);
        return ["\$request->{$m}('{$k}')", 'Request $request'];
    }
    if ($framework === 'thinkphp') {
        $f = one(['input', 'param']);
        $k = one(['id', 'key', 'q', 'name', 'uid']);
        return ["{$f}('{$k}')", ''];
    }
    $g = one(['_GET', '_POST', '_REQUEST', '_COOKIE']);
    $k = one(['id', 'key', 'q', 'name', 'uid', 'ref']);
    return ["\${$g}['{$k}']", ''];
}

/** 类别/框架 => Sink 模板（裸表达式，%s 为污点变量；分号由组装层统一追加） */
function sinkExpr(string $category, string $framework): string
{
    switch ($category) {
        case 'sql-injection':
            if ($framework === 'laravel') {
                return one(['DB::select(%s)', 'DB::statement(%s)', 'DB::unprepared(%s)', 'DB::select(DB::raw(%s))']);
            }
            if ($framework === 'thinkphp') {
                return one(['Db::query(%s)', 'Db::execute(%s)']);
            }
            return one(['mysqli_query($conn, %s)', 'mysqli_query($link, %s)', 'DB::query(%s)']);
        case 'command-injection':
            return one(['system(%s)', 'exec(%s)', 'shell_exec(%s)', 'passthru(%s)', 'popen(%s, \'r\')', 'proc_open(%s, $desc, $pipes)']);
        case 'xss':
            return one(['echo %s', 'print %s', 'echo "result: " . %s']);
        case 'file-include':
            return one(['include %s', 'require %s', 'include_once %s']);
        case 'deserialization':
            return 'unserialize(%s)';
        case 'code-execution':
            return one(['eval(%s)', 'create_function(\'$x\', %s)']);
        case 'unsafe-file-upload':
            return 'move_uploaded_file($_FILES[\'up\'][\'tmp_name\'], %s)';
    }
    throw new RuntimeException("unknown category {$category}");
}

/** 安全形态。返回 [预处理语句列表, Sink 裸表达式（空串=无 Sink）] */
function safeForm(string $category): array
{
    switch ($category) {
        case 'sql-injection':
            return [["\$stmt = \$pdo->prepare('SELECT * FROM t WHERE id = ?')", "\$stmt->execute([\$raw])"], ''];
        case 'command-injection':
            return [['$safe = escapeshellarg($raw)'], 'system($safe)'];
        case 'xss':
            return [['$safe = htmlspecialchars($raw)'], 'echo $safe'];
        case 'file-include':
            return [['$safe = basename($raw)'], 'include $safe'];
        case 'deserialization':
            return [['if (!in_array($raw, ALLOWED, true)) { exit(1); }'], 'unserialize($raw)'];
        case 'code-execution':
            return [[], "eval('return 1 + 1')"];
        case 'unsafe-file-upload':
            return [['$safe = basename($raw)'], 'move_uploaded_file($_FILES[\'up\'][\'tmp_name\'], $safe)'];
    }
    throw new RuntimeException("unknown category {$category}");
}

/** 净化错档（转义与 Sink 档不匹配 → 仍应 PROVEN）。 */
function mismatchSanitizer(string $category): string
{
    switch ($category) {
        case 'sql-injection':
        case 'file-include':
        case 'code-execution':
        case 'unsafe-file-upload':
            return 'htmlspecialchars($raw)';
        case 'command-injection':
        case 'xss':
        case 'deserialization':
            return 'intval($raw)';
    }
    throw new RuntimeException("unknown category {$category}");
}

/** 组装：随机包装（文件顶层/函数/控制器方法/跨方法静态服务）+ 噪声；统一补分号。 */
function assemble(string $framework, array $pre, string $sinkExprBare, bool $crossMethod, string $requestParam, int $seq): string
{
    $noise = one([
        '$counter = 0',
        '$list = range(1, 5)',
        "\$note = 'cache-key-' . strlen('v')",
        'unset($unused)',
    ]);
    $lines = array_values(array_merge($pre, [$noise]));
    $stmt = static function (string $bare): string {
        return $bare === '' ? '' : $bare . ';';
    };

    if ($crossMethod) {
        $service = "Repo{$seq}Service";
        $controller = 'Item' . $seq . 'Controller';
        $serviceBody = "    public static function store(\$value)\n    {\n        " . sprintf($sinkExprBare, '$value') . ";\n        return null;\n    }\n";
        $controllerPre = implode("\n        ", array_map($stmt, $lines));
        return "<?php\n\nclass {$service}\n{\n{$serviceBody}}\n\n"
            . "class {$controller}\n{\n"
            . "    public function store({$requestParam})\n    {\n        {$controllerPre}\n"
            . "        return {$service}::store(\$raw);\n    }\n}\n";
    }

    $body = implode("\n    ", array_filter(array_map($stmt, $lines)));
    $sink = $stmt($sinkExprBare);
    $chunk = ($body === '' ? '' : $body . "\n    ") . $sink . "\n";

    if (($framework === 'laravel' || $framework === 'thinkphp') && mt_rand(0, 9) < 7) {
        $cls = ucfirst(one(['user', 'order', 'post', 'goods', 'account'])) . $seq . 'Controller';
        return "<?php\n\nclass {$cls}\n{\n    public function store({$requestParam})\n    {\n        {$chunk}    }\n}\n";
    }
    // 框架项目非控制器函数不是入口（§8.2 路径敏感按设计判 NOT_REACHABLE）——
    // 函数包装仅用于 vanilla；框架项目其余落文件顶层（恒为入口）
    if ($framework === 'vanilla' && mt_rand(0, 9) < 4) {
        $fn = one(['handle', 'process', 'dispatch', 'run']);
        return "<?php\n\nfunction {$fn}_{$seq}({$requestParam})\n{\n    {$chunk}}\n";
    }
    if ($framework === 'laravel' || $framework === 'thinkphp') {
        $cls = ucfirst(one(['user', 'order', 'post', 'goods', 'account'])) . $seq . 'Controller';
        return "<?php\n\nclass {$cls}\n{\n    public function store({$requestParam})\n    {\n        {$chunk}    }\n}\n";
    }
    return "<?php\n\n" . $chunk;
}

function writeSample(string $dir, array $label, string $code): void
{
    @mkdir($dir, 0775, true);
    file_put_contents($dir . '/code.php', $code);
    file_put_contents($dir . '/label.json', json_encode($label, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");
}

$written = 0;
$seq = 0;
$frameworks = [];
foreach (['vanilla' => 45, 'laravel' => 35, 'thinkphp' => 20] as $name => $weight) {
    $frameworks = array_merge($frameworks, array_fill(0, $weight, $name));
}

foreach (PLAN as $category => [$vuln, $safe, $mismatch, $rule, $p0]) {
    for ($i = 0; $i < $vuln; $i++) {
        $framework = one($frameworks);
        [$source, $requestParam] = sourceFor($framework);
        $cross = $category === 'sql-injection' && mt_rand(0, 9) < 2;
        // 跨方法形态控制器统一以 $raw 传参（assemble 写死），直连形态随机变量名
        $var = $cross ? '$raw' : one(['$raw', '$value', '$payload', '$data', '$input']);
        $pre = ["{$var} = {$source}"];
        if (mt_rand(0, 9) < 3) {
            $pre[] = "if ({$var} === '') { {$var} = 'default'; }";
        }
        // 跨方法形态：污点变量名与服务形参一致（$value）；直连形态用随机变量名
        $sinkVar = $cross ? '$value' : $var;
        $code = assemble($framework, $pre, sprintf(sinkExpr($category, $framework), $sinkVar), $cross, $requestParam, ++$seq);
        writeSample("{$datasetsDir}/syn-{$category}-" . sprintf('%04d', $seq), [
            'sampleId' => "syn-{$category}-" . sprintf('%04d', $seq),
            'countsTowardMetrics' => true,
            'framework' => $framework,
            'category' => $category,
            'expectedFindings' => [['ruleCode' => $rule, 'minVerdict' => 'PROVEN', 'p0' => $p0]],
        ], $code);
        $written++;
    }
    for ($i = 0; $i < $safe; $i++) {
        $framework = one($frameworks);
        [$source] = sourceFor($framework);
        [$pre, $sinkBare] = safeForm($category);
        array_unshift($pre, "\$raw = {$source}");
        $code = assemble($framework, $pre, $sinkBare, false, '', ++$seq);
        writeSample("{$datasetsDir}/syn-safe-{$category}-" . sprintf('%04d', $seq), [
            'sampleId' => "syn-safe-{$category}-" . sprintf('%04d', $seq),
            'countsTowardMetrics' => true,
            'framework' => $framework,
            'category' => 'safe',
            'expectedFindings' => [],
        ], $code);
        $written++;
    }
    for ($i = 0; $i < $mismatch; $i++) {
        $framework = one($frameworks);
        [$source] = sourceFor($framework);
        $pre = ["\$tmp = " . mismatchSanitizer($category)];
        array_unshift($pre, "\$raw = {$source}");
        $code = assemble($framework, $pre, sprintf(sinkExpr($category, $framework), '$tmp'), false, '', ++$seq);
        writeSample("{$datasetsDir}/syn-mismatch-{$category}-" . sprintf('%04d', $seq), [
            'sampleId' => "syn-mismatch-{$category}-" . sprintf('%04d', $seq),
            'countsTowardMetrics' => true,
            'framework' => $framework,
            'category' => $category,
            'expectedFindings' => [['ruleCode' => $rule, 'minVerdict' => 'PROVEN', 'p0' => $p0]],
        ], $code);
        $written++;
    }
}

for ($i = 0; $i < SAFE_GENERAL; $i++) {
    $framework = one($frameworks);
    [$source] = sourceFor($framework);
    $pre = ["\$raw = {$source}"];
    $kind = mt_rand(0, 2);
    if ($kind === 0) {
        $pre[] = "\$stmt = \$pdo->prepare('SELECT * FROM users WHERE email = ?')";
        $pre[] = '$stmt->execute([$raw])';
        $sink = '';
    } elseif ($kind === 1) {
        $pre[] = '$len = strlen($raw)';
        $sink = 'echo $len';
    } else {
        $sink = "setcookie('last', 'static-value')";
    }
    $code = assemble($framework, $pre, $sink, false, '', ++$seq);
    writeSample("{$datasetsDir}/syn-safe-general-" . sprintf('%04d', $seq), [
        'sampleId' => "syn-safe-general-" . sprintf('%04d', $seq),
        'countsTowardMetrics' => true,
        'framework' => $framework,
        'category' => 'safe',
        'expectedFindings' => [],
    ], $code);
    $written++;
}

echo "generated={$written}\n";
