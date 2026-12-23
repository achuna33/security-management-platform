<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker;

use AICodeaudit\PhpAnalysisWorker\Artifact\ZipArtifactExtractor;
use AICodeaudit\PhpAnalysisWorker\Ast\AstFactExtractor;
use AICodeaudit\PhpAnalysisWorker\Authorization\LaravelAuthorizationExtractor;
use AICodeaudit\PhpAnalysisWorker\Framework\ProjectDetector;
use AICodeaudit\PhpAnalysisWorker\Framework\ThinkPhpCveDetector;
use AICodeaudit\PhpAnalysisWorker\Pattern\PatternDetector;
use AICodeaudit\PhpAnalysisWorker\Scan\PathScanner;
use AICodeaudit\PhpAnalysisWorker\Schema\FactsDocument;
use AICodeaudit\PhpAnalysisWorker\Symbol\SymbolIndexer;
use AICodeaudit\PhpAnalysisWorker\Taint\TaintEngine;

/**
 * 共享分析管线：CLI（bin/php-analyze）与 HTTP server（bin/php-server）单一实现。
 *
 * 检测 → 资源限制（§14.4）→ AST 单次解析共享（§13）→ 符号索引（logicalId/调用解析）
 * → 污点引擎（跨方法参数传播 / 返回值 fixpoint / 数组下标敏感 / 路径敏感 NOT_REACHABLE）。
 */
final class AnalysisPipeline
{
    /** §14.4 资源限制默认值（env 可覆盖：PHP_WORKER_MAX_FILES / PHP_WORKER_MAX_FILE_BYTES）。 */
    public const DEFAULT_MAX_FILES = 20000;
    public const DEFAULT_MAX_FILE_BYTES = 2097152; // 2MB

    /**
     * @param string $frameworkHint auto|laravel|thinkphp|symfony|yii|codeigniter|none
     * @param list<string>|null $changedFiles 增量模式（M-P3）：相对路径非空时
     *        污点/Pattern 分析限定「变更文件 + 调用方闭包」，符号/调用图仍全量
     * @param list<string>|null $candidateSinkMethods M-G3 图候选 logicalId；非空时仅验证
     *        候选方法上的污点 finding，空集合保持完整 Worker 扫描
     * @param int|null $maxCallDepth T-01 请求的跨方法污点深度；缺省 8，显式请求帽 14（power-user）
     * @param bool|null $depthEscalation T-01/M-defect7 升档三态：null=未传（自适应：
     *        首遍触帽且时间预算充裕时单次升档）/ true=强制升档 / false=显式关闭（永不升档）
     * @param int|null $timeoutBudgetSeconds M-defect7 自适应升档时间预算（秒）；
     *        null = 缺省 300（对齐 Java analysis.php.worker.timeout-seconds）
     * @param bool|null $vendorSymbols M-defect6 vendor 按需符号解析开关；null = 默认开启
     * @return array<string, mixed> php-facts-v1 全量文档（含 findings）
     */
    public function run(string $projectPath, string $frameworkHint = 'auto', ?array $changedFiles = null,
                        ?string $rulePackJson = null, ?array $candidateSinkMethods = null,
                        ?int $maxCallDepth = null, ?bool $depthEscalation = null,
                        ?int $timeoutBudgetSeconds = null, ?bool $vendorSymbols = null): array
    {
        $real = realpath($projectPath);
        if ($real === false || (!is_dir($real) && !is_file($real))) {
            throw new \InvalidArgumentException("project path does not exist or is not a directory: {$projectPath}");
        }
        // 三期 M-Q0：规则包外置——先应用（校验失败整包拒绝），run 结束重置（HTTP 常驻进程防跨 run 泄漏）
        \AICodeaudit\PhpAnalysisWorker\Rule\RulePack::apply($rulePackJson);
        try {
            return $this->runExtracted($real, $frameworkHint, $changedFiles, $candidateSinkMethods,
                $maxCallDepth, $depthEscalation, $timeoutBudgetSeconds, $vendorSymbols);
        } finally {
            \AICodeaudit\PhpAnalysisWorker\Rule\RulePack::apply(null);
        }
    }

    private function runExtracted(string $real, string $frameworkHint, ?array $changedFiles,
                                  ?array $candidateSinkMethods, ?int $maxCallDepth = null,
                                  ?bool $depthEscalation = null, ?int $timeoutBudgetSeconds = null,
                                  ?bool $vendorSymbols = null): array
    {
        // zip/phar 制品（平台 uploads 的 artifactPath 形态，对齐 go-analysis-worker 契约）：
        // 安全解压到临时目录，单顶层包裹目录下钻一层，分析结束以解压根递归清理
        $extractStarted = microtime(true);
        $extracted = ZipArtifactExtractor::extractIfArchive($real);
        $extractMs = (int) round((microtime(true) - $extractStarted) * 1000);
        try {
            $projectDir = $extracted !== null
                ? ZipArtifactExtractor::singleRootDirectory($extracted)
                : $real;
            $lower = strtolower($real);
            $kind = is_dir($real) ? 'dir'
                : (str_ends_with($lower, '.phar') ? 'phar'
                    : (str_ends_with($lower, '.zip') ? 'zip' : 'file'));
            error_log(sprintf(
                '[php-analysis-worker] artifactKind=%s extracted=%s extractMs=%d projectRoot=%s',
                $kind,
                $extracted !== null ? 'true' : 'false',
                $extractMs,
                $projectDir
            ));
            return $this->runDirectory($projectDir, $frameworkHint, $changedFiles, $candidateSinkMethods,
                $maxCallDepth, $depthEscalation, $timeoutBudgetSeconds, $vendorSymbols);
        } finally {
            if ($extracted !== null) {
                ZipArtifactExtractor::remove($extracted);
            }
        }
    }

    /**
     * @param string $frameworkHint auto|laravel|thinkphp|symfony|yii|codeigniter|none
     * @param list<string>|null $changedFiles
     * @return array<string, mixed> php-facts-v1 全量文档（含 findings）
     */
    private function runDirectory(string $projectPath, string $frameworkHint = 'auto', ?array $changedFiles = null,
                                  ?array $candidateSinkMethods = null, ?int $maxCallDepth = null,
                                  ?bool $depthEscalation = null, ?int $timeoutBudgetSeconds = null,
                                  ?bool $vendorSymbols = null): array
    {
        $real = realpath($projectPath);
        if ($real === false || !is_dir($real)) {
            throw new \InvalidArgumentException("project path does not exist or is not a directory: {$projectPath}");
        }
        $projectPath = $real;

        $hint = strtolower(trim($frameworkHint));
        if ($hint === '' || $hint === 'auto' || $hint === 'thinkphp') {
            $projectPath = ProjectDetector::resolveThinkPhpRoot($projectPath);
        }

        $scanner = new PathScanner();
        $files = $scanner->collectPhpFiles($projectPath);
        $projectInfo = (new ProjectDetector())->detect($projectPath, $files, $frameworkHint);

        $facts = new FactsDocument($projectInfo);
        $files = $this->applyResourceLimits($projectPath, $files, $facts);

        // M-P3 增量：changedFiles（相对路径集合）→ 污点受影响闭包 + Pattern 限定
        //（前置到解析循环前：extract 缓存命中文件的 AST 按需判定依赖 changedSet）
        $incremental = null;
        if (is_array($changedFiles) && $changedFiles !== []) {
            $incremental = ['mode' => 'INCREMENTAL', 'changedCount' => count($changedFiles)];
        }
        $changedSet = [];
        if ($incremental !== null) {
            // 平台 changedFiles 为 zip 内路径（可能含单顶层包裹目录，如 laravel-app/…）；
            // worker 分析以剥壳后的项目根为基准——归一两种形态（E2E 实测暴露）
            $wrapper = basename(rtrim(str_replace('\\', '/', $projectPath), '/')) . '/';
            foreach ($changedFiles as $cf) {
                $normalized = ltrim(str_replace('\\', '/', (string) $cf), '/');
                if (str_starts_with($normalized, $wrapper)) {
                    $normalized = substr($normalized, strlen($wrapper));
                }
                $changedSet[$normalized] = true;
                $changedSet[ltrim(str_replace('\\', '/', (string) $cf), '/')] = true;
            }
        }

        // §13 性能：单次解析共享——extractor 与污点引擎复用同一份 AST，消除双重 parse；
        // M-P3③ extract 缓存（两遍法）：①全量缓存判定与 rows 注入（命中免 parse+extract）→
        // ②增量模式按「受影响文件集」（变更 ∪ 反向调用方闭包 ∪ 前向被调一跳，沿 calls rows
        // 图闭包）决定哪些命中文件仍需 parse AST——未受影响且命中者零 parse（全局 <30% 路径）
        $parser = self::buildParser();
        $asts = [];
        $extractor = new AstFactExtractor($projectPath);
        $authorization = new LaravelAuthorizationExtractor();
        $cache = new \AICodeaudit\PhpAnalysisWorker\Scan\ExtractCache();
        $cacheEnabled = $cache->enabled();
        $cachedHit = [];  // 相对路径 => true
        foreach ($files as $file) {
            $relative = $extractor->relativePath($file);
            $code = file_get_contents($file);
            if ($code === false) {
                $facts->addParseError($relative, 'Failed to read file');
                $asts[$file] = [];
                continue;
            }
            $contentHash = $cacheEnabled ? hash('sha256', $code) : '';
            $cached = $cacheEnabled ? $cache->get($relative, $contentHash) : null;
            if ($cached !== null) {
                $authorization->add((array) ($cached['authorization'] ?? []));
                $cachedHit[$relative] = true;
                foreach (['symbols', 'routes', 'calls'] as $section) {
                    foreach ((array) ($cached[$section] ?? []) as $row) {
                        if ($section === 'symbols') {
                            $facts->addSymbol($row);
                        } elseif ($section === 'routes') {
                            $facts->addRoute($row);
                        } else {
                            $facts->addCall($row);
                        }
                    }
                }
                foreach ((array) ($cached['parseErrors'] ?? []) as $row) {
                    $facts->addParseError((string) ($row['file'] ?? $relative),
                        (string) ($row['message'] ?? ''), $row['line'] ?? null);
                }
                continue; // AST 延迟到受影响集判定后按需 parse
            }
            try {
                $ast = $parser->parse($code);
                if ($ast !== null) {
                    $authorizationFile = $authorization->collect($relative, $ast, $code);
                    $authorization->add($authorizationFile);
                    $before = ['symbols' => $facts->symbols(), 'routes' => $facts->routes(), 'calls' => $facts->calls()];
                    $extractor->extractAstInto($relative, $ast, $facts, $code);
                    if ($cacheEnabled) {
                        $after = ['symbols' => $facts->symbols(), 'routes' => $facts->routes(), 'calls' => $facts->calls()];
                        $cache->put($relative, $contentHash, [
                            'symbols' => self::rowsAdded($before['symbols'], $after['symbols']),
                            'routes' => self::rowsAdded($before['routes'], $after['routes']),
                            'calls' => self::rowsAdded($before['calls'], $after['calls']),
                            'parseErrors' => [],
                            'authorization' => $authorizationFile,
                        ]);
                    }
                }
                $asts[$file] = $ast ?? [];
            } catch (\PhpParser\Error $e) {
                $facts->addParseError($relative, $e->getMessage(), $e->getStartLine());
                $asts[$file] = [];
            }
        }

        $index = (new SymbolIndexer())->build($facts);

        // M-defect6 vendor 按需符号解析（M-Q0 红线兼容）：PathScanner 整目录跳过 vendor
        // 使业务→框架链在边界截断；此处仅按 composer autoload 映射定位「被业务引用的
        // 未解析类/接口/trait/函数」的定义文件，只解析被引用文件并登记进符号索引后重建。
        // vendor 文件只进符号/调用 facts（行级 vendor 标记），不进污点分析文件集——
        // vendor 永不产出 finding；无 composer 映射时不做任何额外扫描。开关可关。
        if ($vendorSymbols === null || $vendorSymbols) {
            $vendorResolved = $this->resolveVendorSymbols($projectPath, $facts, $parser, $extractor);
            if ($vendorResolved > 0) {
                error_log(sprintf('[php-analysis-worker] vendorSymbols=on resolvedFiles=%d', $vendorResolved));
                $index = (new SymbolIndexer())->build($facts); // vendor 符号入索引后重解析调用边
            }
        }

        // ② 增量受影响文件集（SymbolIndexer build 后：calls 边已解析 callerLogicalId/calleeLogicalId）：变更 ∪ 反向调用方闭包（含多态备选）∪ 前向被调一跳——
        //    这些缓存命中文件仍需 parse（污点引擎要 AST：闭包/callable 收集与传播）；
        //    亦作为输出瘦身过滤集（$affectedFiles）
        $affectedFiles = $changedSet;
        if ($incremental !== null && $cachedHit !== []) {
            $fileOfCallable = [];
            foreach ($facts->symbols() as $symbol) {
                if (($symbol['kind'] ?? '') === 'method' || ($symbol['kind'] ?? '') === 'function') {
                    $lid = (string) ($symbol['logicalId'] ?? '');
                    if ($lid !== '') {
                        $fileOfCallable[$lid] = (string) ($symbol['file'] ?? '');
                    }
                }
            }
            $affected = $changedSet;
            $affectedFiles = [];
            $edges = [];
            foreach ($facts->calls() as $call) {
                $caller = (string) ($call['callerLogicalId'] ?? '');
                $callee = (string) ($call['calleeLogicalId'] ?? '');
                if ($caller === '' || $callee === '') {
                    continue;
                }
                $edges[] = [$caller, $callee];
                foreach ((array) ($call['alternateCallees'] ?? []) as $alt) {
                    if (is_string($alt) && $alt !== '') {
                        $edges[] = [$caller, $alt];
                    }
                }
            }
            $fileNeeds = static function (string $logicalId) use ($fileOfCallable, &$affected): void {
                $file = $fileOfCallable[$logicalId] ?? '';
                if ($file !== '') {
                    $affected[$file] = true;
                }
            };
            // 反向调用方闭包（迭代至不动点）+ 前向被调一跳
            $changedFlag = true;
            while ($changedFlag) {
                $changedFlag = false;
                foreach ($edges as [$caller, $callee]) {
                    $calleeFile = $fileOfCallable[$callee] ?? '';
                    $callerFile = $fileOfCallable[$caller] ?? '';
                    if (($calleeFile !== '' && isset($affected[$calleeFile]) && $callerFile !== '' && !isset($affected[$callerFile]))
                        || ($callerFile !== '' && isset($affected[$callerFile]) && $calleeFile !== '' && !isset($affected[$calleeFile]))) {
                        $affected[$callerFile] = true;
                        $affected[$calleeFile] = true;
                        $changedFlag = true;
                    }
                }
            }
            $affectedFiles = $affected;
            foreach ($files as $file) {
                $relative = $extractor->relativePath($file);
                if (isset($cachedHit[$relative]) && isset($affected[$relative])) {
                    $code = file_get_contents($file);
                    $asts[$file] = $code === false ? [] : self::parseOrNull($parser, $code);
                }
            }
        } elseif ($incremental !== null) {
            // 缓存未启用但增量：全量已 parse（无需补 AST），但输出瘦身的受影响闭包仍需计算
            $fileOfCallable = [];
            foreach ($facts->symbols() as $symbol) {
                if (($symbol['kind'] ?? '') === 'method' || ($symbol['kind'] ?? '') === 'function') {
                    $lid = (string) ($symbol['logicalId'] ?? '');
                    if ($lid !== '') {
                        $fileOfCallable[$lid] = (string) ($symbol['file'] ?? '');
                    }
                }
            }
            $affected = $changedSet;
            $edges = [];
            foreach ($facts->calls() as $call) {
                $caller = (string) ($call['callerLogicalId'] ?? '');
                $callee = (string) ($call['calleeLogicalId'] ?? '');
                if ($caller === '' || $callee === '') {
                    continue;
                }
                $edges[] = [$caller, $callee];
                foreach ((array) ($call['alternateCallees'] ?? []) as $alt) {
                    if (is_string($alt) && $alt !== '') {
                        $edges[] = [$caller, $alt];
                    }
                }
            }
            $changedFlag = true;
            while ($changedFlag) {
                $changedFlag = false;
                foreach ($edges as [$caller, $callee]) {
                    $calleeFile = $fileOfCallable[$callee] ?? '';
                    $callerFile = $fileOfCallable[$caller] ?? '';
                    if (($calleeFile !== '' && isset($affected[$calleeFile]) && $callerFile !== '' && !isset($affected[$callerFile]))
                        || ($callerFile !== '' && isset($affected[$callerFile]) && $calleeFile !== '' && !isset($affected[$calleeFile]))) {
                        $affected[$callerFile] = true;
                        $affected[$calleeFile] = true;
                        $changedFlag = true;
                    }
                }
            }
            $affectedFiles = $affected;
        }

        $taintEngine = new TaintEngine($index, $projectPath);
        foreach ($taintEngine->analyze($files, [
            'routes' => $facts->routes(),
            'calls' => $facts->calls(),
            'framework' => (string) ($projectInfo['framework'] ?? 'NONE'),
            'asts' => $asts,
            'affectedFiles' => $incremental !== null ? $changedSet : null,
            'candidateSinkMethods' => $candidateSinkMethods,
            'maxCallDepth' => $maxCallDepth,
            'depthEscalation' => $depthEscalation, // 三态透传：null=自适应 / true / false
            'timeoutBudgetSeconds' => $timeoutBudgetSeconds,
        ]) as $finding) {
            $facts->addFinding($finding);
        }

        // P2 Pattern 规则（§7.3：php-weak-crypto / php-hardcoded-secret）
        // ——纯 AST 结构匹配（非文本正则主扫），CANDIDATE 0.45、severity=medium；
        // 增量模式限定变更文件 AST（M-P3），未变更文件由基线复用
        $patternDetector = new PatternDetector();
        $patternAsts = $incremental !== null
            ? array_intersect_key($asts, array_flip($this->absoluteKeysOf($asts, $projectPath, $changedSet)))
            : $asts;
        foreach ($patternDetector->detect($patternAsts, $projectPath) as $finding) {
            $facts->addFinding($finding);
        }

        // P2 Config Rule（§7.3：php-debug-enabled）——.env APP_DEBUG 与 ThinkPHP app_debug
        //（增量瘦身时此两类 Config/Template 发现需保留输出——在产出点登记）
        $configTemplateFindings = [];
        foreach ($patternDetector->detectEnvDebug($projectPath) as $finding) {
            $facts->addFinding($finding);
            $configTemplateFindings[] = $finding;
        }

        $framework = strtoupper((string) ($projectInfo['framework'] ?? 'NONE'));
        if ($framework === 'THINKPHP') {
            $resolvedRoot = (string) ($projectInfo['root'] ?? $projectPath);
            $cveOn = self::frameworkCveEnabled();
            foreach ((new ThinkPhpCveDetector())->detect($resolvedRoot) as $finding) {
                if (!$cveOn) {
                    $finding['verdict'] = 'CANDIDATE';
                    $finding['severity'] = 'medium';
                    $finding['confidence'] = \AICodeaudit\PhpAnalysisWorker\Taint\ConfidenceScale::CANDIDATE;
                }
                $facts->addFinding($finding);
            }
        } elseif ($framework === 'NONE') {
            $facts->addWarning(
                'PHP_CVE_SKIPPED_NO_FRAMEWORK',
                'framework=NONE，跳过 ThinkPHP 调度器 CVE 签名检测'
            );
        }

        // M-P2 模板原样输出（Blade {!! !!} / Twig |raw，§6.6）——文本检测极廉价，保持全量
        $templateFiles = $scanner->collectTemplateFiles($projectPath);
        foreach ($patternDetector->detectTemplateRawOutputs($templateFiles, $projectPath) as $finding) {
            $facts->addFinding($finding);
            $configTemplateFindings[] = $finding;
        }

        $result = $facts->toArray();
        if ($result['parseErrors'] !== [] || $result['warnings'] !== []) { $authorization->gap('PARSE_OR_SCAN_GAPS_PRESENT'); }
        $result['businessRelationFacts'] = $authorization->finish($result['symbols'], $incremental !== null);
        $exactRoutes = LaravelAuthorizationExtractor::entryRoutes($result['businessRelationFacts']);
        $registrations = [];
        foreach ($exactRoutes as $route) { $registrations[$route['registrationFile'] . ':' . $route['registrationLine'] . ':' . $route['method']][] = $route; }
        foreach ($result['routes'] as &$route) {
            $key = ($route['file'] ?? '') . ':' . ($route['line'] ?? 0) . ':' . ($route['httpMethod'] ?? '');
            if (!empty($registrations[$key])) { $route = array_merge($route, array_shift($registrations[$key])); }
        }
        unset($route);
        foreach ($registrations as $pending) { array_push($result['routes'], ...$pending); }
        if ($incremental !== null) {
            // M-P3③ 输出增量瘦身（计划 §6.1 第 2 条）：增量 run 只输出受影响闭包文件的段
            //（symbols/calls/routes/findings/parseErrors），未变更文件的 findings/图由平台复用
            // 基线（Java 侧 findingMerge upsert + callGraph 跳过重写）——消除全量 encode/传输
            $result['incremental'] = $incremental;
            $filteredSymbols = [];
            $filteredSymbolIds = [];
            foreach ((array) ($result['symbols'] ?? []) as $row) {
                // 语义图的类层级边可能跨文件指向未变更类；保留 class 事实，
                // 让 Java 侧增量替换可以重建 EXTENDS/IMPLEMENTS/USES_TRAIT。
                if (($row['kind'] ?? '') === 'class'
                    || isset($affectedFiles[(string) ($row['file'] ?? '')])) {
                    $filteredSymbols[] = $row;
                    if (isset($row['logicalId'])) {
                        $filteredSymbolIds[(string) $row['logicalId']] = true;
                    }
                }
            }
            // 图替换需要保留受影响边的边界端点，否则平台删除受影响文件后无法
            // MERGE 新边到仍在基线中的未变更方法。
            $boundaryIds = [];
            foreach ((array) ($result['calls'] ?? []) as $call) {
                foreach (['callerLogicalId', 'calleeLogicalId'] as $key) {
                    $id = (string) ($call[$key] ?? '');
                    if ($id !== '' && !isset($filteredSymbolIds[$id])) {
                        $boundaryIds[$id] = true;
                    }
                }
                foreach ((array) ($call['alternateCallees'] ?? []) as $alternate) {
                    $id = (string) $alternate;
                    if ($id !== '' && !isset($filteredSymbolIds[$id])) {
                        $boundaryIds[$id] = true;
                    }
                }
            }
            if ($boundaryIds !== []) {
                foreach ((array) ($result['symbols'] ?? []) as $row) {
                    $id = (string) ($row['logicalId'] ?? '');
                    if ($id !== '' && isset($boundaryIds[$id]) && !isset($filteredSymbolIds[$id])) {
                        $filteredSymbols[] = $row;
                        $filteredSymbolIds[$id] = true;
                    }
                }
            }
            $result['symbols'] = $filteredSymbols;
            foreach (['routes', 'calls', 'findings', 'parseErrors'] as $section) {
                $result[$section] = array_values(array_filter(
                    (array) ($result[$section] ?? []),
                    static fn(array $row): bool => isset($affectedFiles[(string) ($row['file'] ?? '')])
                ));
            }
            $result['affectedFiles'] = array_values(array_keys($affectedFiles));
            // .env/模板 Config 发现无 PHP 文件归属：始终保留输出（复扫可见性）
            foreach ($configTemplateFindings as $row) {
                $result['findings'][] = $row;
            }
        }
        return $result;
    }

    /** 增量限定：asts（绝对路径键）中挑出相对路径命中 changedSet 的键。 @param array<string, true> $changedSet @return list<string> */
    private function absoluteKeysOf(array $asts, string $projectPath, array $changedSet): array
    {
        $root = rtrim(str_replace('\\', '/', $projectPath), '/') . '/';
        $keys = [];
        foreach (array_keys($asts) as $abs) {
            $normalized = str_replace('\\', '/', (string) $abs);
            $relative = str_starts_with($normalized, $root) ? substr($normalized, strlen($root)) : $normalized;
            if (isset($changedSet[$relative])) {
                $keys[] = $abs;
            }
        }
        return $keys;
    }

    /**
     * M-defect6 vendor 按需符号解析：收集业务侧未解析符号 → composer autoload 映射定位
     * vendor 定义文件 → 只解析被引用文件并登记进 facts（symbols/calls 行级 vendor=true
     * 标记，Java 侧可按需过滤）。返回解析的文件数（0 = 无映射或无未解析引用）。
     *
     * 追踪面（may）：
     * - class 符号的 extends/implements/use trait 未解析引用（多态与继承链关键）；
     * - static 调用未解析目标（classLiteral FQCN）；instance 调用未解析 receiverType；
     * - 未解析函数调用 → composer autoload_files 全表（helpers.php 形态，短名无映射）。
     *
     * @return int 解析的 vendor 文件数
     */
    private function resolveVendorSymbols(string $projectPath, FactsDocument $facts,
                                          \PhpParser\Parser $parser, AstFactExtractor $extractor): int
    {
        $resolver = new \AICodeaudit\PhpAnalysisWorker\Symbol\VendorSymbolResolver($projectPath);
        if (!$resolver->available()) {
            return 0; // 无 composer autoload 映射：不做任何额外扫描（红线）
        }
        $knownClasses = [];
        foreach ($facts->symbols() as $symbol) {
            if (($symbol['kind'] ?? '') === 'class') {
                $knownClasses[strtolower(ltrim((string) ($symbol['fqcn'] ?? ''), '\\'))] = true;
            }
        }
        $neededClasses = [];
        $needFunctionFiles = false;
        foreach ($facts->symbols() as $symbol) {
            if (($symbol['kind'] ?? '') !== 'class') {
                continue;
            }
            $refs = [(string) ($symbol['parent'] ?? '')];
            foreach ((array) ($symbol['interfaces'] ?? []) as $iface) {
                $refs[] = (string) $iface;
            }
            foreach ((array) ($symbol['traits'] ?? []) as $trait) {
                $refs[] = (string) $trait;
            }
            foreach ($refs as $ref) {
                $lower = strtolower(ltrim($ref, '\\'));
                if ($lower === '' || in_array($lower, ['self', 'static', 'parent'], true)
                    || isset($knownClasses[$lower])) {
                    continue;
                }
                if (str_contains($lower, '\\')) {
                    // 仅追 FQCN 引用（use 导入后主形态）；裸短名无映射依据，不猜
                    $neededClasses[$lower] = true;
                }
            }
        }
        foreach ($facts->calls() as $call) {
            if ((string) ($call['calleeLogicalId'] ?? '') !== '') {
                continue; // 已解析
            }
            $kind = (string) ($call['kind'] ?? '');
            if ($kind === 'static') {
                $class = (string) ($call['classLiteral'] ?? '');
                $to = (string) ($call['to'] ?? '');
                if ($class === '' && ($sep = strpos($to, '::')) !== false) {
                    $class = substr($to, 0, $sep);
                }
                $lower = strtolower(ltrim($class, '\\'));
                if ($lower !== '' && str_contains($lower, '\\') && !isset($knownClasses[$lower])) {
                    $neededClasses[$lower] = true;
                }
            } elseif ($kind === 'function') {
                // 未解析函数调用（config()/app() 等 helpers 短名）：触发 autoload_files
                // 全表追踪（函数无 PSR 映射）；全表受 MAX_VENDOR_FILES 上限约束
                $target = (string) ($call['functionNameLiteral'] ?? '');
                if ($target === '' || $target === '<dynamic>') {
                    $target = (string) ($call['to'] ?? '');
                }
                if ($target !== '' && $target !== '<dynamic>' && !str_starts_with($target, '\\')) {
                    $needFunctionFiles = true;
                }
            } elseif ($kind === 'instance') {
                $receiverType = strtolower(ltrim((string) ($call['receiverType'] ?? ''), '\\'));
                if ($receiverType !== '' && str_contains($receiverType, '\\')
                    && !isset($knownClasses[$receiverType])) {
                    $neededClasses[$receiverType] = true;
                }
            }
        }
        $files = [];
        foreach (array_keys($neededClasses) as $fqcnLower) {
            $file = $resolver->resolveClassFile($fqcnLower);
            if ($file !== null) {
                $files[$file] = true;
            }
        }
        if ($needFunctionFiles) {
            foreach ($resolver->functionFiles() as $file) {
                $files[$file] = true;
            }
        }
        if ($files === []) {
            return 0;
        }
        $ordered = array_keys($files);
        sort($ordered);
        $cap = \AICodeaudit\PhpAnalysisWorker\Symbol\VendorSymbolResolver::MAX_VENDOR_FILES;
        $parsed = 0;
        foreach (array_slice($ordered, 0, $cap) as $file) {
            $code = @file_get_contents($file);
            if ($code === false || strlen($code) > self::DEFAULT_MAX_FILE_BYTES) {
                continue;
            }
            try {
                $ast = $parser->parse($code);
                if ($ast === null) {
                    continue;
                }
                // vendor 文件解析错误只记日志（不进 parseErrors——vendor 失败不应把
                // 业务扫描 completeness 降为 PARTIAL）；vendor 只进符号/调用 facts
                $extractor->extractAstInto($extractor->relativePath($file), $ast, $facts);
                $parsed++;
            } catch (\PhpParser\Error $e) {
                error_log(sprintf('[php-analysis-worker] vendor file parse failed: %s (%s)', $file, $e->getMessage()));
            }
        }
        if (count($ordered) > $cap) {
            error_log(sprintf(
                '[php-analysis-worker] vendorSymbols 需求文件 %d 超单 run 上限 %d，余量符号保持未解析',
                count($ordered),
                $cap
            ));
        }
        $this->markVendorRows($facts);
        return $parsed;
    }

    /** M-defect6：vendor 文件来源的 symbols/calls 行打 vendor=true（Java 侧过滤依据）。 */
    private function markVendorRows(FactsDocument $facts): void
    {
        $isVendorRow = static fn(array $row): bool =>
            str_starts_with(str_replace('\\', '/', (string) ($row['file'] ?? '')), 'vendor/');
        $symbols = $facts->symbols();
        foreach ($symbols as &$row) {
            if ($isVendorRow($row)) {
                $row['vendor'] = true;
            }
        }
        unset($row);
        $facts->replaceSymbols($symbols);
        $calls = $facts->calls();
        foreach ($calls as &$row) {
            if ($isVendorRow($row)) {
                $row['vendor'] = true;
            }
        }
        unset($row);
        $facts->replaceCalls($calls);
    }

    /**
     * §14.4：文件数与单文件大小上限；超限不中断扫描，降级记录 parseErrors
     * （Java 侧 parseErrorCount>0 → completeness=PARTIAL）。
     *
     * @param list<string> $files 绝对路径（PathScanner 已排序）
     * @return list<string>
     */
    private function applyResourceLimits(string $projectPath, array $files, FactsDocument $facts): array
    {
        $maxFiles = self::intEnv('PHP_WORKER_MAX_FILES', self::DEFAULT_MAX_FILES);
        if ($maxFiles > 0 && count($files) > $maxFiles) {
            $skipped = count($files) - $maxFiles;
            $files = array_slice($files, 0, $maxFiles);
            $facts->addParseError('(scanner)',
                "PHP 文件数超过上限 {$maxFiles}，已截断（跳过 {$skipped} 个文件，结果可能不完整）");
        }
        $maxBytes = self::intEnv('PHP_WORKER_MAX_FILE_BYTES', self::DEFAULT_MAX_FILE_BYTES);
        if ($maxBytes > 0) {
            $root = rtrim(str_replace('\\', '/', $projectPath), '/');
            $kept = [];
            foreach ($files as $file) {
                $size = @filesize($file);
                if ($size !== false && $size > $maxBytes) {
                    $relative = ltrim(str_replace('\\', '/', $file), '/');
                    if (str_starts_with($relative, $root . '/')) {
                        $relative = substr($relative, strlen($root) + 1);
                    }
                    $facts->addParseError($relative,
                        "文件大小超过上限 {$maxBytes} 字节，跳过解析（结果可能不完整）");
                    continue;
                }
                $kept[] = $file;
            }
            $files = $kept;
        }
        return $files;
    }

    private static function intEnv(string $name, int $default): int
    {
        $raw = getenv($name);
        if ($raw === false || $raw === '' || !ctype_digit($raw)) {
            return $default;
        }
        return (int) $raw;
    }

    /** @param list<Node\Stmt>|null $ast */
    private static function parseOrNull(\PhpParser\Parser $parser, string $code): array
    {
        try {
            return $parser->parse($code) ?? [];
        } catch (\PhpParser\Error) {
            return [];
        }
    }

    /** @param list<array<string, mixed>> $before @param list<array<string, mixed>> $after @return list<array<string, mixed>> */
    private static function rowsAdded(array $before, array $after): array
    {
        return count($after) > count($before) ? array_slice($after, count($before)) : [];
    }

    public static function frameworkCveEnabled(): bool
    {
        $raw = getenv('ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED');
        if ($raw === false || $raw === '') {
            return false;
        }
        return in_array(strtolower(trim((string) $raw)), ['1', 'true', 'yes', 'on'], true);
    }

    private static function buildParser(): \PhpParser\Parser
    {
        return \AICodeaudit\PhpAnalysisWorker\Ast\CompatiblePhpParser::create();
    }
}
