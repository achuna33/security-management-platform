<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Taint;

use AICodeaudit\PhpAnalysisWorker\Symbol\SymbolIndex;
use AICodeaudit\PhpAnalysisWorker\Ast\CallArgs;
use AICodeaudit\PhpAnalysisWorker\Ast\IncludePathResolver;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\Parser;
use PhpParser\PrettyPrinter\Standard;

/**
 * PHP 污点引擎（M2-lite：方法内流敏感 + 跨方法参数传播）。
 *
 * 污点按上下文分档（§6.5 Sanitizer 矩阵）：sql / xss / cmd / file / generic。
 * Source（超全局、Laravel/ThinkPHP 输入 API）污染全档；Sanitizer 只清对应档
 * （intval→sql、htmlspecialchars→xss、escapeshellarg→cmd、basename→file；
 * in_array 严格白名单清全档）；addslashes / *_real_escape_string 不是 Sanitizer（§6.5.2）。
 *
 * 跨方法：从污点调用点沿已解析调用边携带「污点实参」重分析被调方法
 * （call-string-lite，默认深度 <= 8，显式请求可至绝对帽 14；depthEscalation 开启时
 * 截断前沿触发条件升档 +4 重跑，T-01）；返回值经 fixpoint 传播。
 * verdict：PROVEN（完整 Source→Sink 链）/ SANITIZED（Sink 命中但有效档被清，
 * 仅证据行，由 Java 侧落库闸门过滤为不落漏洞行）。
 */
final class TaintEngine
{
    private const KINDS = ['sql', 'xss', 'cmd', 'file', 'generic'];
    /** 默认跨方法污点深度；无图候选时强制不超过此值。 */
    private const DEFAULT_MAX_CALL_DEPTH = 8;
    /** 有非空 candidateSinkMethods 时允许请求加深的绝对帽。 */
    /** M-R3 候选规模启发式：Java 侧少量候选（≤10）请求 14；本闸为跨方法污点深度绝对上限。 */
    private const ABSOLUTE_MAX_CALL_DEPTH = 14;
    private const MAX_ENTRY_REACH = 8;

    /** T-01 条件升档步长：截断前沿非空且开关开启时 maxCallDepth += 4（帽 ABSOLUTE）。 */
    private const DEPTH_ESCALATION_STEP = 4;

    /**
     * M-defect7 自适应升档时间预算系数：depthEscalation 未显式传入时（三态 auto），
     * 首遍 Phase B 触帽且耗时 < 请求超时预算 × 0.5 才执行一次升档重跑。
     * 取 0.5 的理由：升档重跑成本 ≈ 单遍 Phase B 成本（seeds 重放 + 深链增量），
     * 首遍低于预算一半时重跑大概率不超时（2 倍安全系数，另为 findings 编码/传输留余量）。
     */
    private const ADAPTIVE_BUDGET_FRACTION = 0.5;

    /** M-defect7 自适应升档默认超时预算（秒）：对齐 Java 侧 analysis.php.worker.timeout-seconds 默认 300。 */
    private const DEFAULT_TIMEOUT_BUDGET_SECONDS = 300;

    /** TODO-066 ADR-D：include 内联深度帽（同链去重之外的总深防线，防模板链嵌套爆炸）。 */
    private const INCLUDE_INLINE_MAX_DEPTH = 4;

    /** 本 run 生效的跨方法深度帽（analyze 入口按候选与请求解析）。 */
    private int $maxCallDepth = self::DEFAULT_MAX_CALL_DEPTH;

    /**
     * T-01/M-defect7 条件升档三态：'on' 显式开启（触帽即升档，可多跳）/ 'off' 显式关闭
     * （永不升档）/ 'auto' 未传（自适应：首遍触帽且时间预算充裕时单次升档）。
     * CLI --depth-escalation / HTTP depthEscalation。
     */
    private string $depthEscalationMode = 'off';

    /** M-defect7 自适应升档的时间预算（秒；请求 timeoutBudgetSeconds 可覆盖，缺省 300）。 */
    private int $timeoutBudgetSeconds = self::DEFAULT_TIMEOUT_BUDGET_SECONDS;

    private const FIX_ADVICE = [
        'php-sql-injection-raw-query' => '使用 PDO prepare+bind、Laravel/ThinkPHP Query Builder 参数绑定，禁止拼接 Raw SQL。',
        'php-command-injection' => '避免拼接系统命令；必须执行时使用白名单参数并配合 escapeshellarg。',
        'php-code-execution' => '移除动态代码执行；使用显式分支、白名单映射或安全解释器。',
        'php-file-inclusion' => '使用固定模板映射或白名单文件名，禁止用户输入直接控制包含路径。',
        'php-path-traversal-read' => 'basename 去目录 + 白名单目录基准，校验 realpath 在允许根内。',
        'php-path-traversal-write' => '白名单目录 + 白名单扩展名，拒绝路径穿越段。',
        'php-unserialize-tainted' => '改用 JSON 等安全格式；必须反序列化时使用 allowed_classes 白名单并校验签名。',
        'php-xss-raw-output' => '使用 htmlspecialchars/e() 转义后再输出；Blade 使用 {{ }} 而非 {!! !!}。',
        'php-ssrf' => '协议/主机白名单，禁止用户控制内网地址；限制超时与重定向。',
        'php-xxe' => '禁用外部实体（解析器选项关闭外部实体加载），使用安全解析配置。',
        'php-weak-crypto' => '口令散列改用 password_hash/password_verify；对称加密禁用 ECB/DES/RC4，使用 AES-GCM/CBC + 随机 IV。',
        'php-hardcoded-secret' => '密钥移入环境变量或密钥管理服务，代码中只保留读取逻辑；轮换已泄露密钥。',
    ];

    private Parser $parser;
    private Standard $printer;

    /** @var array<string, string> 类属性类型表：'fqcn\prop'（小写）=> FQCN（M-P1 构造注入推断，跨方法） */
    private array $classPropTypes = [];

    /** @var array<string, array<string, string>> 构造器提升属性类型缓存：类 fqcn 小写 => [prop 小写 => 类型] */
    private array $promotedCache = [];

    /** @var list<array<string, mixed>> resolved calls 上下文（M-P3 反向调用方闭包用） */
    private array $callsContext = [];

    /**
     * SymbolIndexer 已解析的调用边：callerLogicalId|line => callee logicalId 列表。
     * 污点侧 AST 解析失败时回退，消除「图有边、Phase B 断链」。
     *
     * @var array<string, list<string>>
     */
    private array $resolvedCallsBySite = [];

    /** @var array<string, array<string, mixed>> 静态属性污点槽：'fqcn::$prop'（小写）=> {kinds, trace}（Q2 跨方法） */
    private array $staticPropTaint = [];

    /** @var array<string, list<string>> 静态属性读者：键 => 读取该键的 callable logicalId（Q2 写后读重分析） */
    private array $staticPropReaders = [];

    /**
     * M-defect2 引擎级全局污点存储（上下文不敏感 may 语义）：
     * 键 '$g'（小写）=> {kinds, trace}。写入面：`global $g; $g = <tainted>`（global 引用
     * 赋值写穿透）与 `$GLOBALS['g'] = <tainted>`（字面键写穿透）；读取面：`global $g`
     * 声明变量读与 `$GLOBALS['g']` 精确键读。跨函数/跨文件共享一份存储。
     *
     * @var array<string, array{kinds: list<string>, trace: list<array<string, mixed>>}>
     */
    private array $globalTaint = [];

    /** @var array<string, array<string, true>> 全局污点读者：键 => 读取该键的 callable logicalId（写后读重分析） */
    private array $globalTaintReaders = [];

    /** @var array<string, list<Node\Stmt>> TODO-066：relativePath => 顶层可执行语句（内联目标，声明语句跳过） */
    private array $includeTopLevels = [];

    /** @var array<string, array{node: Node\Stmt\ClassMethod|Node\Stmt\Function_, file: string, class: ?string, params: list<?string>}> */
    private array $callables = [];

    /** @var array<string, list<string>> logicalId => 返回污点档位（fixpoint 产物，Phase A2 使用） */
    private array $returnsTaint = [];

    /** @var array<string, list<list<string>>|null> T-05 参数档位返回摘要：
     *      logicalId => [paramIndex => 该形参全档污染时的返回幸存档]（无参 callable 为 null）。
     *      调用点以 实参档 ∩ 幸存档 替代无条件透传——intval 包装判净、透传函数保真。 */
    private array $paramReturns = [];

    /** @var array<string, true> T-05 摘要计算中标记（递归环保守回退透传）。 */
    private array $paramReturnsInProgress = [];

    /** @var array<string, array{node: Node\Expr\Closure|Node\Expr\ArrowFunction, file: string, class: ?string, enclosing: string}>
     *      T-02 闭包定义注册表：closureId => 定义（pseudo-callee 合成与 HOF 内联绑定取回用） */
    private array $closureDefs = [];

    /** @var array<string, string> T-02 类属性闭包表：'fqcn\prop'（小写）=> closureId（$this->cb 跨方法） */
    private array $classPropClosures = [];

    public function __construct(private SymbolIndex $index, private string $projectPath)
    {
        $this->parser = \AICodeaudit\PhpAnalysisWorker\Ast\CompatiblePhpParser::create();
        $this->printer = new Standard();
    }

    /**
     * 跨方法污点深度帽：默认 8；显式请求是 power-user 语义，无候选也允许至绝对帽 14
     * （T-01 解钳——此前无候选时被钳回 8，显式 --max-call-depth 12 静默失效）。
     *
     * @param array<string, mixed> $context
     */
    public static function resolveMaxCallDepth(array $context): int
    {
        $candidates = $context['candidateSinkMethods'] ?? null;
        $hasCandidates = is_array($candidates) && $candidates !== [];
        $requested = $context['maxCallDepth'] ?? null;
        $requestedInt = is_int($requested) || (is_string($requested) && is_numeric($requested))
            ? (int) $requested
            : null;
        if ($requestedInt !== null && $requestedInt <= 0) {
            $requestedInt = null;
        }
        if ($requestedInt === null) {
            return self::DEFAULT_MAX_CALL_DEPTH;
        }
        return max(1, min(self::ABSOLUTE_MAX_CALL_DEPTH, $requestedInt));
    }

    /**
     * T-01 条件升档开关：depthEscalation（bool 或 'true'/'1'）。
     *
     * @param array<string, mixed> $context
     */
    public static function resolveDepthEscalation(array $context): bool
    {
        $flag = $context['depthEscalation'] ?? false;
        if (is_bool($flag)) {
            return $flag;
        }
        return in_array($flag, [1, '1', 'true', 'on'], true);
    }

    /**
     * M-defect7 升档三态解析：未传（null）→ 'auto'（自适应升档，带时间预算保护）；
     * true / 'true' / '1' / 'on' → 'on'（T-01 显式开启，现行为）；false / 'false' / '0' /
     * 'off' / '' / 0 → 'off'（显式关闭，语义不变：永不升档）；其余未知值按未传处理。
     *
     * @param array<string, mixed> $context
     */
    public static function resolveDepthEscalationMode(array $context): string
    {
        if (!array_key_exists('depthEscalation', $context) || $context['depthEscalation'] === null) {
            return 'auto';
        }
        $flag = $context['depthEscalation'];
        if (is_bool($flag)) {
            return $flag ? 'on' : 'off';
        }
        if (in_array($flag, [1, '1', 'true', 'on'], true)) {
            return 'on';
        }
        if (in_array($flag, [0, '0', 'false', 'off', ''], true)) {
            return 'off';
        }
        return 'auto';
    }

    /**
     * M-defect7 自适应升档时间预算（秒）：请求 timeoutBudgetSeconds（数值且 >0）覆盖；
     * 缺省 300（对齐 Java 侧 analysis.php.worker.timeout-seconds 出厂值）。
     *
     * @param array<string, mixed> $context
     */
    public static function resolveTimeoutBudgetSeconds(array $context): int
    {
        $raw = $context['timeoutBudgetSeconds'] ?? null;
        if ((is_int($raw) || (is_string($raw) && is_numeric($raw))) && (int) $raw > 0) {
            return (int) $raw;
        }
        return self::DEFAULT_TIMEOUT_BUDGET_SECONDS;
    }

    /**
     * @param list<string> $files 绝对路径
     * @param array{routes?: list<array<string, mixed>>, calls?: list<array<string, mixed>>, framework?: string,
     *        asts?: array<string, ?list<PhpParser\Node\Stmt>>} $context
     *        路径敏感 NOT_REACHABLE 上下文：routes（路由 facts）与 calls（已解析调用边）
     *        candidateSinkMethods：图候选 logicalId，非空时作为 Worker 验证白名单
     *        构建入口集与可达闭包；缺省时按「文件顶层 + 全部公开方法」保守入口。
     *        asts：管线单次解析的共享 AST（绝对路径 → 语句列表；失败文件为空列表），
     *        命中时不再重复 file_get_contents+parse（§13 性能：消除双重 parse）。
     * @return list<array<string, mixed>>
     */
    public function analyze(array $files, array $context = []): array
    {
        $findings = [];
        $queue = [];
        $asts = $context['asts'] ?? [];
        $this->callsContext = $context['calls'] ?? [];
        $this->resolvedCallsBySite = $this->buildResolvedCallsBySite($this->callsContext);
        $this->includeTopLevels = []; // TODO-066：内联目标表随 run 重建（防常驻进程跨 run 泄漏）
        $this->globalTaint = []; // M-defect2：全局污点存储随 run 重建（防常驻进程跨 run 泄漏）
        $this->globalTaintReaders = [];
        $this->maxCallDepth = self::resolveMaxCallDepth($context);
        $this->depthEscalationMode = self::resolveDepthEscalationMode($context);
        $this->timeoutBudgetSeconds = self::resolveTimeoutBudgetSeconds($context);
        foreach ($files as $file) {
            if (array_key_exists($file, $asts)) {
                $ast = $asts[$file] ?? [];
            } else {
                try {
                    $ast = $this->parser->parse(file_get_contents($file) ?: '');
                } catch (\Throwable) {
                    continue;
                }
                if ($ast === null) {
                    continue;
                }
            }
            foreach ($this->collectCallables($ast, $file) as $logicalId => $meta) {
                $this->callables[$logicalId] = $meta;
            }
            // TODO-066 S2：include 内联目标预构建（在文件循环内取 AST——缓存命中文件
            // 无共享 asts 键，走上方自 parse 路径，此处统一覆盖）。声明语句跳过
            // （class/trait/interface/enum/function 已在全局符号层）；解析失败文件自然无条目。
            $top = $this->extractTopLevelStmts($ast);
            if ($top !== []) {
                $this->includeTopLevels[$this->relativePath($file)] = $top;
            }
        }

        // M-P3 增量模式：changedFiles 非空时限定分析范围——变更文件 callables ∪
        # 调用方闭包（未变更 caller 的污点要能流进变更方法）；callables 表保持全量
        # （Phase B 被调链沿 callSites 传播不受限）；findings 只产出受影响闭包，
        # 未变更文件由平台侧复用基线（findingMerge 口径）
        $affected = $this->affectedCallableIds($context['affectedFiles'] ?? null);

        // Phase A1：全部调用点以干净参数分析，收集直接发现、污点调用边与返回污点材料
        $analyses = [];
        foreach ($this->callables as $logicalId => $meta) {
            if ($affected !== null && !isset($affected[$logicalId])) {
                continue;
            }
            $result = $this->analyzeCallable($meta, []);
            $analyses[$logicalId] = $result;
            foreach ($result['findings'] as $finding) {
                $findings[] = $finding;
            }
            foreach ($result['callSites'] as $site) {
                $site['depth'] = 1;
                $queue[] = $site;
            }
        }

        // 返回值污点 fixpoint：方法 return 内部 Source（returnKinds）或
        // return 链上的被调方已判 returnsTaint（returnCalls）→ 本方法返回污点
        $this->returnsTaint = [];
        do {
            $changed = false;
            foreach ($analyses as $logicalId => $result) {
                if (isset($this->returnsTaint[$logicalId])) {
                    continue;
                }
                if (!empty($result['returnKinds'])) {
                    $this->returnsTaint[$logicalId] = $result['returnKinds'];
                    $changed = true;
                    continue;
                }
                $propagated = [];
                foreach ($result['returnCalls'] as $callee) {
                    if (isset($this->returnsTaint[$callee])) {
                        $propagated = array_merge($propagated, $this->returnsTaint[$callee]);
                    }
                }
                if ($propagated !== []) {
                    $this->returnsTaint[$logicalId] = array_values(array_unique($propagated));
                    $changed = true;
                }
            }
        } while ($changed);

        // Phase A2：返回值污点再分析——调用结果继承被调方 return 档位
        // （$v = readInput() 且 readInput 返回内部 Source 时 $v 变污点）
        if ($this->returnsTaint !== []) {
            foreach ($this->callables as $logicalId2 => $meta) {
                if ($affected !== null && !isset($affected[$logicalId2])) {
                    continue;
                }
                $result = $this->analyzeCallable($meta, []);
                foreach ($result['findings'] as $finding) {
                    $findings[] = $finding;
                }
                foreach ($result['callSites'] as $site) {
                    $site['depth'] = 1;
                    $queue[] = $site;
                }
            }
        }

        // Phase B：沿污点实参重分析被调方法（状态去重 + 深度帽）。
        // T-01 条件升档：触帽丢弃前沿非空且 depthEscalation='on' 时加深 +4 重跑
        // （visited 重置、seeds 重放；findings 跨轮叠加由 dedup 按 ruleCode|file|line
        // 收敛；步进帽 ABSOLUTE，8→12→14 两跳封顶；'off' 时行为与单轮逐字节一致）。
        // M-defect7 'auto'（请求未传 depthEscalation）：首遍触帽且首遍耗时 < 预算 × 50%
        // 时执行一次升档重跑（自适应），预算紧张不升档（防超时回退）。
        $seeds = $queue;
        $phaseBStartedAt = microtime(true);
        $autoEscalations = 0;
        while (true) {
            $truncatedFrontiers = 0;
            $visited = [];
            $queue = $seeds;
            while ($queue !== []) {
                $site = array_shift($queue);
                if ($site['depth'] >= $this->maxCallDepth) {
                    $truncatedFrontiers++;
                    continue;
                }
                $callee = $site['callee'];
                $meta = $this->callables[$callee] ?? null;
                if ($meta === null) {
                    continue;
                }
                $initialTaint = [];
                foreach ($site['args'] as $arg) {
                    if ($arg['kinds'] === []) {
                        continue;
                    }
                    $paramName = $meta['params'][$arg['index']] ?? null;
                    if ($paramName === null) {
                        continue;
                    }
                    $key = '$' . strtolower($paramName);
                    $initialTaint[$key] = [
                        'kinds' => $arg['kinds'],
                        'sanitizers' => $arg['sanitizers'] ?? [],
                        'trace' => array_merge($arg['trace'], [[
                            'kind' => 'param',
                            'file' => $site['file'],
                            'line' => $site['line'],
                            'expr' => $site['expr'],
                            'logicalId' => $site['callerLogicalId'],
                        ]]),
                    ];
                }
                if ($initialTaint === []) {
                    continue;
                }
                $signature = $callee . '|' . implode(',', array_keys($initialTaint));
                if (isset($visited[$signature])) {
                    continue;
                }
                $visited[$signature] = true;
                $result = $this->analyzeCallable($meta, $initialTaint);
                foreach ($result['findings'] as $finding) {
                    $findings[] = $finding;
                }
                foreach ($result['callSites'] as $next) {
                    $next['depth'] = $site['depth'] + 1;
                    $queue[] = $next;
                }
            }
            $nextCap = min(self::ABSOLUTE_MAX_CALL_DEPTH, $this->maxCallDepth + self::DEPTH_ESCALATION_STEP);
            if ($this->depthEscalationMode === 'off'
                || $truncatedFrontiers === 0
                || $nextCap <= $this->maxCallDepth) {
                break;
            }
            if ($this->depthEscalationMode === 'auto') {
                // 自适应：只允许一次升档；首遍累计耗时超预算一半 → 放弃升档（预算保护）
                $elapsed = microtime(true) - $phaseBStartedAt;
                if ($autoEscalations > 0
                    || $elapsed > $this->timeoutBudgetSeconds * self::ADAPTIVE_BUDGET_FRACTION) {
                    break;
                }
                $autoEscalations++;
            }
            $this->maxCallDepth = $nextCap;
        }

        // Q2 静态属性写后读：Phase B 使槽污染时，重分析读取该槽的 callables（跨方法状态完成闭环）
        foreach ($this->staticPropTaint as $key => $_entry) {
            foreach (array_keys($this->staticPropReaders[$key] ?? []) as $readerId) {
                $meta = $this->callables[$readerId] ?? null;
                if ($meta === null) {
                    continue;
                }
                $rf = $this->analyzeCallable($meta, [])['findings'];
                foreach ($rf as $finding) {
                    $findings[] = $finding;
                }
            }
        }
        // M-defect2 全局污点写后读：与 Q2 静态属性同构——Phase A/B 期间全局存储被写入
        // （global 赋值 / $GLOBALS 写穿透），且读者（global 声明 / $GLOBALS 精确键读）
        // 分析先于写者时 A1 首遍看不到污点 → run 末尾重分析读者补上 may 传播
        foreach (array_keys($this->globalTaint) as $key) {
            foreach (array_keys($this->globalTaintReaders[$key] ?? []) as $readerId) {
                $meta = $this->callables[$readerId] ?? null;
                if ($meta === null) {
                    continue;
                }
                $rf = $this->analyzeCallable($meta, [])['findings'];
                foreach ($rf as $finding) {
                    $findings[] = $finding;
                }
            }
        }
        $findings = $this->filterGraphCandidates($this->dedup($findings), $context['candidateSinkMethods'] ?? null);
        return $this->demoteFrameworkLibraryNoise($this->applyReachability($findings, $context));
    }

    /**
     * 图层只给出可能的 Sink，最终是否命中仍由本引擎值流结果决定。
     * 没有候选时不收窄，兼容首次构图和图服务暂时不可用。
     *
     * @param list<array<string, mixed>> $findings
     * @param list<string>|null $candidates
     * @return list<array<string, mixed>>
     */
    private function filterGraphCandidates(array $findings, ?array $candidates): array
    {
        if (!is_array($candidates) || $candidates === []) {
            return $findings;
        }
        $allowed = [];
        foreach ($candidates as $candidate) {
            if (is_string($candidate) && $candidate !== '') {
                $allowed[$candidate] = true;
            }
        }
        if ($allowed === []) {
            return $findings;
        }
        return array_values(array_filter($findings, static function (array $finding) use ($allowed): bool {
            $logicalId = (string) ($finding['logicalId'] ?? '');
            // Pattern/config findings do not have Sink logicalId，不能被图候选误删。
            return $logicalId === '' || isset($allowed[$logicalId]);
        }));
    }

    // ---------------------------------------------------------------- 路径敏感可达性（§8.2 降误报）

    /**
     * 入口集：文件顶层作用域 + 路由 action 解析 + 控制器公开方法（框架项目）；
     * vanilla 项目（framework NONE 等）保守取全部公开方法。
     * 沿已解析调用边 BFS 得可达闭包；Sink 所在方法不可达时 PROVEN → NOT_REACHABLE
     * 证据行（severity low、confidence 封顶 ConfidenceScale::NEGATIVE；Java 侧闸门保证不落漏洞行）。
     *
     * @param list<array<string, mixed>> $findings
     * @param array{routes?: list<array<string, mixed>>, calls?: list<array<string, mixed>>, framework?: string} $context
     * @return list<array<string, mixed>>
     */
    private function applyReachability(array $findings, array $context): array
    {
        $framework = strtoupper((string) ($context['framework'] ?? 'NONE'));
        $entries = [];
        $entryMetadata = [];
        foreach ($this->callables as $logicalId => $meta) {
            if (str_ends_with($logicalId, '#file-scope')) {
                $entries[$logicalId] = true;
                $entryMetadata[$logicalId][] = [
                    'entryType' => 'file',
                    'entryLogicalId' => $logicalId,
                ];
                continue;
            }
            if (($meta['visibility'] ?? 'public') !== 'public') {
                continue; // protected/private 只能经调用边到达
            }
            $class = (string) ($meta['class'] ?? '');
            $short = str_contains($class, '\\') ? substr($class, strrpos($class, '\\') + 1) : $class;
            // 控制器约定：类名以 Controller 结尾（Laravel/Symfony 风格）或
            // 位于 controller(s)/ 目录（ThinkPHP app/controller/Index 风格）
            $file = str_replace('\\', '/', (string) ($meta['file'] ?? ''));
            $isController = str_ends_with(strtolower($short), 'controller')
                || str_contains($file, '/controllers/')
                || str_contains($file, '/controller/');
            if (in_array($framework, ['LARAVEL', 'THINKPHP', 'SYMFONY', 'YII', 'CODEIGNITER'], true)) {
                // M-P2：五框架控制器公开方法视为入口；非控制器方法只能经路由/调用边到达
                if ($isController) {
                    $entries[$logicalId] = true;
                    $entryMetadata[$logicalId][] = [
                        'entryType' => 'controller',
                        'entryLogicalId' => $logicalId,
                    ];
                }
            } else {
                $entries[$logicalId] = true; // 未知/vanilla 框架：公开方法保守视为入口
                $entryMetadata[$logicalId][] = [
                    'entryType' => 'public-method',
                    'entryLogicalId' => $logicalId,
                ];
            }
        }
        foreach ($this->routeEntryMetadata($context['routes'] ?? []) as $id => $metadata) {
            $entries[$id] = true;
            $entryMetadata[$id] = array_merge($entryMetadata[$id] ?? [], $metadata);
        }

        // Q2 入口集扩展：artisan 命令（*Command::handle）、队列 Job（implements ShouldQueue 的
        // handle）、事件监听器（*Listener 的 public 方法）——此前这些入口只能经路由/调用边
        // 到达，真实 Laravel 中多为独立入口（NOT_REACHABLE 保守面偏大）
        $shouldQueueImpls = [];
        foreach ($this->index->implementorsOf ?? [] as $iface => $impls) {
            if (str_ends_with($iface, 'shouldqueue')) {
                foreach ($impls as $impl) {
                    $shouldQueueImpls = array_merge($shouldQueueImpls, [$impl],
                        $this->index->childrenOf[$impl] ?? []);
                }
            }
        }
        foreach ($this->callables as $logicalId => $meta) {
            $class = (string) ($meta['class'] ?? '');
            if ($class === '' || ($meta['visibility'] ?? 'public') !== 'public') {
                continue;
            }
            $short = str_contains($class, '\\') ? substr($class, strrpos($class, '\\') + 1) : $class;
            $shortLower = strtolower($short);
            $nameLower = strtolower((string) ($meta['name'] ?? ''));
            $isCommand = str_ends_with($shortLower, 'command');
            $isListener = str_ends_with($shortLower, 'listener');
            $isQueueJob = in_array(strtolower(ltrim($class, '\\')), $shouldQueueImpls, true);
            if (($isCommand && in_array($nameLower, ['handle', '__invoke'], true))
                || ($isQueueJob && in_array($nameLower, ['handle'], true))
                || $isListener) {
                $entries[$logicalId] = true;
                $entryMetadata[$logicalId][] = [
                    'entryType' => $isCommand ? 'artisan-command' : ($isQueueJob ? 'queue-job' : 'listener'),
                    'entryLogicalId' => $logicalId,
                ];
            }
        }

        // M2.3 入口权限语境：给全部入口元数据标注 authContext
        // （unauthenticated / low_privilege / privileged / authenticated）——
        // FastAdmin/ThinkPHP 系 noNeedLogin/noNeedPermission 属性 + superadmin 自查惯例
        foreach ($entryMetadata as $id => &$metadataList) {
            $meta = $this->callables[$id] ?? null;
            if ($meta === null || ($meta['class'] ?? '') === '') {
                continue; // file-scope 伪入口跳过
            }
            $authContext = $this->authContextOf($meta);
            foreach ($metadataList as &$metadataItem) {
                $metadataItem['authContext'] = $authContext;
            }
            unset($metadataItem);
        }
        unset($metadataList);

        $adjacency = [];
        foreach (($context['calls'] ?? []) as $call) {
            $caller = (string) ($call['callerLogicalId'] ?? '');
            $callee = (string) ($call['calleeLogicalId'] ?? '');
            if ($caller !== '' && $callee !== '') {
                $adjacency[$caller][] = ['to' => $callee, 'polymorphic' => false];
            }
            // M-P1 多态/动态多目标：备选目标同等参与可达性（may 边）
            foreach ((array) ($call['alternateCallees'] ?? []) as $alt) {
                if (is_string($alt) && $alt !== '' && $caller !== '') {
                    $adjacency[$caller][] = ['to' => $alt, 'polymorphic' => true];
                }
            }
        }
        $reachable = $entries;
        $queue = array_keys($entries);
        while ($queue !== []) {
            $current = array_shift($queue);
            foreach ($adjacency[$current] ?? [] as $edge) {
                $next = (string) ($edge['to'] ?? '');
                if ($next === '') {
                    continue;
                }
                if (!isset($reachable[$next])) {
                    $reachable[$next] = true;
                    $queue[] = $next;
                }
            }
        }

        foreach ($findings as &$finding) {
            if (($finding['verdict'] ?? '') !== 'PROVEN') {
                continue;
            }
            $logicalId = (string) ($finding['logicalId'] ?? '');
            if ($logicalId === '') {
                continue;
            }
            $chains = $this->entryReachForSink(
                $logicalId,
                $entries,
                $entryMetadata,
                $adjacency
            );
            $finding['entryReach'] = $chains;
            if ($chains !== []) {
                // T-01 三值状态：capped BFS 命中 → reachable（链数触帽时仍标截断）
                $finding['entryReachStatus'] = 'reachable';
                if (count($chains) >= self::MAX_ENTRY_REACH) {
                    $finding['entryReachTruncated'] = true;
                }
            } elseif (isset($reachable[$logicalId])) {
                // T-01：capped BFS 未命中但全局（无帽）可达——反向 next 指针取真实链，
                // 消灭「PROVEN 落库但 entryReach 静默为空」的口径不一致
                $finding['entryReach'] = $this->entryReachForSink(
                    $logicalId,
                    $entries,
                    $entryMetadata,
                    $adjacency,
                    $this->reverseNextToSink($logicalId, $adjacency)
                );
                $finding['entryReachStatus'] = 'truncated';
                $finding['entryReachTruncated'] = true;
            } else {
                $finding['entryReachStatus'] = 'isolated';
            }
            if (isset($reachable[$logicalId])) {
                continue;
            }
            $finding['verdict'] = 'NOT_REACHABLE';
            $finding['severity'] = 'low';
            $finding['confidence'] = ConfidenceScale::NEGATIVE;
            $finding['message'] = 'Sink 命中且污点可证，但所在方法不在入口（路由/控制器公开方法/文件顶层）'
                . '可达链路上，仅保留证据行。'
                // TODO-065 施奈尔审查：可达性判定基于当前调用图，图存在已知盲区
                //（vendor 依赖、未解析动态调用），不可单独作为安全放行依据
                . '注意：该判定基于静态调用图，图存在已知盲区（vendor 依赖、动态调用），不可单独作为放行依据。';
        }
        unset($finding);
        return $findings;
    }

    /**
     * 为每个污点 sink 生成有限数量的入口→sink 结构链。
     *
     * @param array<string, true> $entries
     * @param array<string, list<array<string, mixed>>> $entryMetadata
     * @param array<string, list<array{to: string, polymorphic: bool}>> $adjacency
    /**
     * 为每个污点 sink 生成有限数量的入口→sink 结构链。
     *
     * @param array<string, list<array{to: string, polymorphic: bool}>> $adjacency
     * @param array{next: array<string, string>, poly: array<string, bool>}|null $reverseMap
     *        T-01 无帽模式：reverseNextToSink 产物，传入时改用 next 指针重构链（深度不受 maxCallDepth 约束）
     * @return list<array<string, mixed>>
     */
    private function entryReachForSink(
        string $sinkLogicalId,
        array $entries,
        array $entryMetadata,
        array $adjacency,
        ?array $reverseMap = null
    ): array {
        $chains = [];
        $seen = [];
        foreach (array_keys($entries) as $entryId) {
            if (count($chains) >= self::MAX_ENTRY_REACH) {
                break;
            }
            $path = $reverseMap === null
                ? $this->findEntryPath($entryId, $sinkLogicalId, $adjacency)
                : $this->pathFromReverseMap($entryId, $sinkLogicalId, $reverseMap);
            if ($path === null) {
                continue;
            }
            foreach ($entryMetadata[$entryId] ?? [[
                'entryType' => 'unknown',
                'entryLogicalId' => $entryId,
            ]] as $metadata) {
                if (count($chains) >= self::MAX_ENTRY_REACH) {
                    break;
                }
                $routeUri = isset($metadata['routeUri']) ? (string) $metadata['routeUri'] : '';
                $routeMethod = isset($metadata['routeHttpMethod'])
                    ? (string) $metadata['routeHttpMethod'] : '';
                $key = ($metadata['entryType'] ?? 'unknown') . '|'
                    . ($metadata['entryLogicalId'] ?? $entryId) . '|'
                    . $routeMethod . '|' . $routeUri . '|'
                    . implode('>', $path['nodes']);
                if (isset($seen[$key])) {
                    continue;
                }
                $seen[$key] = true;
                $chain = [
                    'entryType' => (string) ($metadata['entryType'] ?? 'unknown'),
                    'entryLogicalId' => (string) ($metadata['entryLogicalId'] ?? $entryId),
                    'sinkLogicalId' => $sinkLogicalId,
                    'depth' => count($path['nodes']) - 1,
                    'nodes' => $path['nodes'],
                    'polymorphic' => $path['polymorphic'],
                ];
                // M2.3：入口权限语境随链透出（severity 调整与 AI 复核的上下文输入）
                if (isset($metadata['authContext']) && (string) $metadata['authContext'] !== '') {
                    $chain['authContext'] = (string) $metadata['authContext'];
                }
                if ($routeUri !== '') {
                    $chain['routeUri'] = $routeUri;
                }
                if ($routeMethod !== '') {
                    $chain['routeHttpMethod'] = $routeMethod;
                }
                if (isset($metadata['routeFramework']) && (string) $metadata['routeFramework'] !== '') {
                    $chain['routeFramework'] = (string) $metadata['routeFramework'];
                }
                $chains[] = $chain;
            }
        }
        return $chains;
    }

    /**
     * T-01 无帽可达链：从 sink 反向 BFS 建每节点「到 sink 的下一跳」指针（O(V+E)），
     * 供 capped BFS 截断（entryReachStatus=truncated）时重构真实链。
     *
     * @param array<string, list<array{to: string, polymorphic: bool}>> $adjacency
     * @return array{next: array<string, string>, poly: array<string, bool>}
     */
    private function reverseNextToSink(string $sinkLogicalId, array $adjacency): array
    {
        $reverse = [];
        foreach ($adjacency as $caller => $edges) {
            foreach ($edges as $edge) {
                $reverse[(string) $edge['to']][] = [
                    'from' => (string) $caller,
                    'poly' => !empty($edge['polymorphic']),
                ];
            }
        }
        $next = [$sinkLogicalId => ''];
        $poly = [];
        $queue = [$sinkLogicalId];
        while ($queue !== []) {
            $current = array_shift($queue);
            foreach ($reverse[$current] ?? [] as $edge) {
                $from = $edge['from'];
                if ($from === '' || isset($next[$from])) {
                    continue;
                }
                $next[$from] = $current;
                $poly[$from] = $edge['poly'];
                $queue[] = $from;
            }
        }
        return ['next' => $next, 'poly' => $poly];
    }

    /**
     * 按 next 指针重构 entry→sink 链；entry 不可达 sink 时 null。
     *
     * @param array{next: array<string, string>, poly: array<string, bool>} $reverseMap
     * @return array{nodes: list<string>, polymorphic: bool}|null
     */
    private function pathFromReverseMap(string $entryId, string $sinkLogicalId, array $reverseMap): ?array
    {
        if ($entryId === $sinkLogicalId) {
            return ['nodes' => [$entryId], 'polymorphic' => false];
        }
        if (!isset($reverseMap['next'][$entryId])) {
            return null;
        }
        $nodes = [$entryId];
        $polymorphic = false;
        $current = $entryId;
        $guard = 0;
        while ($current !== $sinkLogicalId) {
            $next = $reverseMap['next'][$current] ?? '';
            if ($next === '') {
                return null; // 指针断裂（不应发生，防御性兜底）
            }
            $nodes[] = $next;
            $polymorphic = $polymorphic || !empty($reverseMap['poly'][$current]);
            $current = $next;
            if (++$guard > 10000) {
                return null; // 环防御
            }
        }
        return ['nodes' => $nodes, 'polymorphic' => $polymorphic];
    }

    /**
     * @param array<string, list<array{to: string, polymorphic: bool}>> $adjacency
     * @return array{nodes: list<string>, polymorphic: bool}|null
     */
    private function findEntryPath(string $entryId, string $sinkLogicalId, array $adjacency): ?array
    {
        if ($entryId === $sinkLogicalId) {
            return ['nodes' => [$entryId], 'polymorphic' => false];
        }
        $queue = [[
            'node' => $entryId,
            'nodes' => [$entryId],
            'polymorphic' => false,
        ]];
        $visited = [$entryId => true];
        while ($queue !== []) {
            $current = array_shift($queue);
            $nodes = $current['nodes'];
            if (count($nodes) - 1 >= $this->maxCallDepth) {
                continue;
            }
            foreach ($adjacency[$current['node']] ?? [] as $edge) {
                $next = (string) ($edge['to'] ?? '');
                if ($next === '' || isset($visited[$next])) {
                    continue;
                }
                $nextNodes = array_merge($nodes, [$next]);
                $nextPolymorphic = $current['polymorphic'] || !empty($edge['polymorphic']);
                if ($next === $sinkLogicalId) {
                    return ['nodes' => $nextNodes, 'polymorphic' => $nextPolymorphic];
                }
                $visited[$next] = true;
                $queue[] = [
                    'node' => $next,
                    'nodes' => $nextNodes,
                    'polymorphic' => $nextPolymorphic,
                ];
            }
        }
        return null;
    }

    /**
     * @param list<array<string, mixed>> $routes
     * @return array<string, list<array<string, mixed>>>
     */
    private function routeEntryMetadata(array $routes): array
    {
        $metadata = [];
        foreach ($routes as $route) {
            $resolved = $this->resolveRouteActionTarget((string) ($route['action'] ?? ''));
            if ($resolved === null) {
                continue;
            }
            $metadata[$resolved][] = [
                'entryType' => 'route',
                'entryLogicalId' => $resolved,
                'routeUri' => (string) ($route['uri'] ?? ''),
                'routeHttpMethod' => (string) ($route['httpMethod'] ?? ''),
                'routeFramework' => (string) ($route['framework'] ?? ''),
            ];
        }
        return $metadata;
    }

    /**
     * 路由 action → 方法 logicalId。
     * 支持两种形态：
     * - "Controller@method" / "Fqcn\Controller@method"（Laravel）
     * - "controller/method" / "app/controller/method"（M2.2 ThinkPHP 斜杠形态：末两段
     *   = 控制器短名 + 方法名；按 TP 命名惯例候选短名回退解析——Xxx / XxxController / 驼峰变体）
     *
     * @param list<array<string, mixed>> $routes
     * @return array<string, true>
     */
    private function routeEntryIds(array $routes): array
    {
        $ids = [];
        foreach ($routes as $route) {
            $resolved = $this->resolveRouteActionTarget((string) ($route['action'] ?? ''));
            if ($resolved !== null) {
                $ids[$resolved] = true;
            }
        }
        return $ids;
    }

    /** 路由 action → 方法 logicalId（@ 与斜杠两形态共用解析）。 */
    private function resolveRouteActionTarget(string $action): ?string
    {
        $action = trim($action);
        if ($action === '') {
            return null;
        }
        $sep = strpos($action, '@');
        if ($sep !== false && $sep > 0 && $sep + 1 < strlen($action)) {
            $class = substr($action, 0, $sep);
            $method = substr($action, $sep + 1);
            $resolved = $this->index->resolveStaticTarget($class, $method);
            if ($resolved === null && !str_contains($class, '\\')) {
                $short = $this->index->classByShortName[strtolower($class)] ?? null;
                if ($short !== null && $short !== '') {
                    $resolved = $this->index->resolveStaticTarget($short, $method);
                }
            }
            return $resolved;
        }
        // M2.2 ThinkPHP 斜杠形态：'index/user/read' / 'admin/index/index'
        $parts = explode('/', $action);
        if (count($parts) < 2) {
            return null;
        }
        $method = $parts[count($parts) - 1];
        if ($method === '') {
            return null;
        }
        $segment = $parts[count($parts) - 2];
        if ($segment === '') {
            return null;
        }
        $camel = str_replace(' ', '', ucwords(str_replace(['-', '_'], ' ', $segment)));
        foreach (array_unique([$segment, $camel, $segment . 'controller', $camel . 'controller']) as $candidate) {
            $short = $this->index->classByShortName[strtolower($candidate)] ?? null;
            if ($short !== null && $short !== '') {
                $resolved = $this->index->resolveStaticTarget($short, $method);
                if ($resolved !== null) {
                    return $resolved;
                }
            }
        }
        return null;
    }

    // ---------------------------------------------------------------- 调用点收集

    /**
     * @param list<Node\Stmt> $ast
     * @return array<string, array{node: Node\Stmt\ClassMethod|Node\Stmt\Function_, file: string, class: ?string, params: list<?string>}>
     */
    private function collectCallables(array $ast, string $file): array
    {
        $relative = $this->relativePath($file);
        $collector = new CallableCollector($relative);
        $traverser = new NodeTraverser();
        $traverser->addVisitor($collector);
        $traverser->traverse($ast);

        // M2.3 authContext：FastAdmin/ThinkPHP 系控制器鉴权旁路属性提取
        $this->collectAuthBypassProps($ast);

        // 文件顶层作用域（排除类/trait/函数声明）作为伪调用点
        $topLevel = [];
        foreach ($ast as $stmt) {
            $inner = $stmt instanceof Node\Stmt\Namespace_ ? ($stmt->stmts ?? []) : [$stmt];
            foreach ($inner as $child) {
                if (!$child instanceof Node\Stmt\Class_
                    && !$child instanceof Node\Stmt\Trait_
                    && !$child instanceof Node\Stmt\Function_) {
                    $topLevel[] = $child;
                }
            }
        }
        // §1.3.3 唯一性：同文件同名符号碰撞时，方法以短类名限定 Class::method
        // （与 SymbolIndexer 同一规则）；函数保持原名（PHP 同文件函数不可重名）
        $counts = [];
        foreach ($collector->entries as $entry) {
            $counts[$entry['name']] = ($counts[$entry['name']] ?? 0) + 1;
        }
        $result = [];
        foreach ($collector->entries as $entry) {
            $qualify = ($counts[$entry['name']] ?? 0) > 1 && $entry['class'] !== null;
            $id = 'php:' . $relative . '#' . ($qualify ? $this->shortClassName((string) $entry['class']) . '::' . $entry['name'] : $entry['name']);
            $entry['logicalId'] = $id;
            $result[$id] = $entry;
        }
        if ($topLevel !== []) {
            $result['php:' . $relative . '#file-scope'] = [
                'node' => new Node\Stmt\ClassMethod('file-scope', ['stmts' => $topLevel]),
                'file' => $relative,
                'class' => null,
                'params' => [],
                'logicalId' => 'php:' . $relative . '#file-scope',
            ];
        }
        return $result;
    }

    /** 短类名（命名空间尾部）。 */
    private function shortClassName(string $class): string
    {
        return str_contains($class, '\\') ? substr($class, strrpos($class, '\\') + 1) : $class;
    }

    /** @var array<string, array<string, list<string>>> M2.3：类 FQCN(小写) => noNeedLogin/noNeedPermission 方法名(小写,含 '*') */
    private array $authBypassProps = [];

    /** M2.3：提取类属性 noNeedLogin / noNeedPermission（FastAdmin/ThinkPHP 系鉴权旁路惯例）。 */
    private function collectAuthBypassProps(array $ast): void
    {
        foreach ($ast as $stmt) {
            $inner = $stmt instanceof Node\Stmt\Namespace_ ? ($stmt->stmts ?? []) : [$stmt];
            $ns = $stmt instanceof Node\Stmt\Namespace_ && $stmt->name !== null ? $stmt->name->toString() : '';
            foreach ($inner as $child) {
                if (!$child instanceof Node\Stmt\Class_ || $child->name === null) {
                    continue;
                }
                $fqcn = strtolower(ltrim(($ns !== '' ? $ns . '\\' : '') . $child->name->toString(), '\\'));
                foreach ($child->stmts as $member) {
                    if (!$member instanceof Node\Stmt\Property) {
                        continue;
                    }
                    foreach ($member->props as $prop) {
                        $lower = strtolower($prop->name->toString());
                        if ($lower !== 'noneedlogin' && $lower !== 'noneedpermission') {
                            continue;
                        }
                        $values = [];
                        if ($prop->default instanceof Node\Expr\Array_) {
                            foreach ($prop->default->items as $item) {
                                if ($item !== null && $item->value instanceof Node\Scalar\String_) {
                                    $values[] = strtolower($item->value->value);
                                }
                            }
                        }
                        $this->authBypassProps[$fqcn][$lower] = $values;
                    }
                }
            }
        }
    }

    /**
     * M2.3 入口权限语境（保守有序判定）：
     * unauthenticated（noNeedLogin 命中）> privileged（方法体 superadmin 自查）
     * > low_privilege（noNeedPermission 命中）> authenticated（默认：需登录+权限节点）。
     *
     * @param array{node?: mixed, class?: ?string, name?: ?string} $meta
     */
    private function authContextOf(array $meta): string
    {
        $class = strtolower(ltrim((string) ($meta['class'] ?? ''), '\\'));
        $method = strtolower((string) ($meta['name'] ?? ''));
        if ($class !== '') {
            $props = $this->authBypassProps[$class] ?? [];
            $noLogin = $props['noneedlogin'] ?? [];
            if (in_array('*', $noLogin, true) || in_array($method, $noLogin, true)) {
                return 'unauthenticated';
            }
        }
        $node = $meta['node'] ?? null;
        if ($node instanceof Node\Stmt\ClassMethod && $this->bodyCallsSuperAdmin($node)) {
            return 'privileged';
        }
        if ($class !== '') {
            $noPerm = ($this->authBypassProps[$class] ?? [])['noneedpermission'] ?? [];
            if (in_array('*', $noPerm, true) || in_array($method, $noPerm, true)) {
                return 'low_privilege';
            }
        }
        return 'authenticated';
    }

    /** 方法体内是否含 superadmin 自查调用（isSuperAdmin 等）。 */
    private function bodyCallsSuperAdmin(Node\Stmt\ClassMethod $method): bool
    {
        $found = (new \PhpParser\NodeFinder())->find($method->stmts ?? [], static function (Node $n): bool {
            if ($n instanceof Node\Expr\MethodCall || $n instanceof Node\Expr\StaticCall) {
                $name = $n->name;
                if ($name instanceof Node\Identifier && str_contains(strtolower($name->toString()), 'superadmin')) {
                    return true;
                }
            }
            return false;
        });
        return $found !== [];
    }

    /**
     * TODO-066（ADR-D）：文件顶层可执行语句（内联视角）——剥 Namespace_ 壳，
     * 排除全部声明语句（class/trait/interface/enum/function：符号在全局索引层，
     * 重复执行无语义）。与 collectCallables 的 file-scope 伪调用点规则略异
     * （后者允许声明进入 stmts，walkStmt 对声明无操作；此处显式排除）。
     *
     * @param list<Node\Stmt> $ast
     * @return list<Node\Stmt>
     */
    private function extractTopLevelStmts(array $ast): array
    {
        $top = [];
        foreach ($ast as $stmt) {
            $inner = $stmt instanceof Node\Stmt\Namespace_ ? ($stmt->stmts ?? []) : [$stmt];
            foreach ($inner as $child) {
                if ($child instanceof Node\Stmt\Class_
                    || $child instanceof Node\Stmt\Trait_
                    || $child instanceof Node\Stmt\Interface_
                    || $child instanceof Node\Stmt\Enum_
                    || $child instanceof Node\Stmt\Function_) {
                    continue;
                }
                $top[] = $child;
            }
        }
        return $top;
    }

    /**
     * @param array{node: Node\Stmt\ClassMethod|Node\Stmt\Function_, file: string, class: ?string, params: list<?string>} $meta
     * @param array<string, array{kinds: list<string>, trace: list<array<string, mixed>>}> $initialTaint
     * @return array{findings: list<array<string, mixed>>, callSites: list<array<string, mixed>>}
     */
    private function analyzeCallable(array $meta, array $initialTaint): array
    {
        $state = [
            'file' => $meta['file'],
            'logicalId' => $meta['logicalId'] ?? ('php:' . $meta['file'] . '#' . $this->methodNameOf($meta['node'])),
            'class' => $meta['class'],
            'tainted' => $initialTaint,
            'sanitized' => [],
            'findings' => [],
            'callSites' => [],
            'returnKinds' => [],
            'returnCalls' => [],
            'varCallSources' => [],
            'condDepth' => 0,
            // TODO-066 ADR-D：include 内联同链去重（A↔B 环防线之一）
            'includeChain' => [],
            // M-P1 实例类型推断（§6.4）：形参类型声明 + $v = new X 赋值点 + 动态名字面量
            'varTypes' => $this->initialVarTypes($meta['node'], $meta['class'] ?? null),
            'stringLiterals' => [],
            // T-02 闭包绑定：'$var' / '$this->prop' / '$arr[k]' 槽位键 => closureId
            'closureOf' => [],
            // T-03 二阶动态：Reflection 目标（'ok:<logicalId>' | 'dynamic'）与
            // callable 数组对（['Q','run'] 存入变量后 call_user_func_array 调用）
            'reflectionTargets' => [],
            'arrayLiterals' => [],
            'htmlTainted' => [],
            'visibility' => $meta['visibility'] ?? 'public',
            // M-defect2：global $g 声明集（键 '$g'，赋值写穿透全局存储）
            'globalVars' => [],
            // M-defect2：extract($_GET) 后未知变量读取的 may 污点档（null = 未见 extract）
            'extractedTaint' => null,
            // M-defect2：extract 污点不作用于形参（形参符号表优先于导入键）
            'extractedSkip' => [],
        ];
        foreach (($meta['params'] ?? []) as $paramName) {
            if (is_string($paramName) && $paramName !== '') {
                $state['extractedSkip']['$' . strtolower($paramName)] = true;
            }
        }
        $stmts = $meta['node']->stmts ?? [];
        $this->walkStmts($stmts, $state);
        return [
            'findings' => $state['findings'],
            'callSites' => $state['callSites'],
            'returnKinds' => $state['returnKinds'],
            'returnCalls' => $state['returnCalls'],
        ];
    }

    /** @return array<string, string> '$var' 小写 => 类型 FQCN（形参类型声明） */
    private function initialVarTypes(Node\Stmt\ClassMethod|Node\Stmt\Function_ $node, ?string $classFqcn): array
    {
        $types = [];
        foreach ($node->params as $param) {
            if ($param instanceof Node\Param
                && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)
                && $param->type instanceof Node\Name) {
                $types['$' . strtolower($param->var->name)] = $this->index->resolveTypeHintToFqcn(
                    $param->type->toString(),
                    $classFqcn
                );
            }
        }
        return $types;
    }

    /**
     * @param list<array<string, mixed>> $calls
     * @return array<string, list<string>>
     */
    private function buildResolvedCallsBySite(array $calls): array
    {
        $index = [];
        foreach ($calls as $call) {
            $caller = (string) ($call['callerLogicalId'] ?? '');
            $line = (int) ($call['line'] ?? 0);
            if ($caller === '' || $line <= 0) {
                continue;
            }
            $key = $caller . '|' . $line;
            $targets = [];
            $primary = (string) ($call['calleeLogicalId'] ?? '');
            if ($primary !== '') {
                $targets[] = $primary;
            }
            foreach ((array) ($call['alternateCallees'] ?? []) as $alt) {
                if (is_string($alt) && $alt !== '') {
                    $targets[] = $alt;
                }
            }
            if ($targets === []) {
                continue;
            }
            $index[$key] = array_values(array_unique(array_merge($index[$key] ?? [], $targets)));
        }
        return $index;
    }

    /**
     * 图侧已解析、污点侧 resolveCallees 未命中时的回退（同 caller + 行号）。
     *
     * @return list<string>
     */
    private function calleesFromResolvedFacts(string $callerLogicalId, int $line): array
    {
        if ($callerLogicalId === '' || $line <= 0) {
            return [];
        }
        return $this->resolvedCallsBySite[$callerLogicalId . '|' . $line] ?? [];
    }

    /**
     * 受影响 callables（M-P3）：changedFiles（相对路径集合）非空时返回白名单，
     * null 表示全量。白名单 = 变更文件 callables ∪ 其传递调用方（caller 闭包，
     * 沿 resolved calls 反向迭代至不动点——未变更 caller 的 Source 链要能流进变更方法）。
     * @param array<string, true>|null $changedFiles
     * @return array<string, true>|null
     */
    private function affectedCallableIds(?array $changedFiles): ?array
    {
        if ($changedFiles === null || $changedFiles === []) {
            return null;
        }
        $affected = [];
        foreach ($this->callables as $logicalId => $meta) {
            if (isset($changedFiles[(string) ($meta['file'] ?? '')])) {
                $affected[$logicalId] = true;
            }
        }
        // 反向调用方闭包：caller→callee 边的 callee 在 affected 时并入 caller
        $edges = [];
        foreach (($this->callsContext ?? []) as $call) {
            $caller = (string) ($call['callerLogicalId'] ?? '');
            $callee = (string) ($call['calleeLogicalId'] ?? '');
            if ($caller !== '' && $callee !== '') {
                $edges[] = [$caller, $callee];
                foreach ((array) ($call['alternateCallees'] ?? []) as $alt) {
                    if (is_string($alt) && $alt !== '') {
                        $edges[] = [$caller, $alt];
                    }
                }
            }
        }
        $changedFlag = true;
        while ($changedFlag) {
            $changedFlag = false;
            foreach ($edges as [$caller, $callee]) {
                if (isset($affected[$callee]) && !isset($affected[$caller])
                    && isset($this->callables[$caller])) {
                    $affected[$caller] = true;
                    $changedFlag = true;
                }
            }
        }
        return $affected;
    }

    private function methodNameOf(Node\Stmt\ClassMethod|Node\Stmt\Function_ $node): string
    {
        return $node->name->toString();
    }

    // ---------------------------------------------------------------- 语句层

    /** @param list<Node\Stmt> $stmts */
    private function walkStmts(array $stmts, array &$state): void
    {
        foreach ($stmts as $stmt) {
            $this->walkStmt($stmt, $state);
        }
    }

    private function walkStmt(Node\Stmt $stmt, array &$state): void
    {
        if ($stmt instanceof Node\Stmt\Expression) {
            $this->evalExpr($stmt->expr, $state);
            return;
        }
        if ($stmt instanceof Node\Stmt\Echo_) {
            foreach ($stmt->exprs as $expr) {
                $result = $this->evalExpr($expr, $state);
                $this->checkSinkKinds(TaintRules::XSS_RULE, 'xss', $result, $state, $stmt->getStartLine(), $expr);
            }
            return;
        }
        if ($stmt instanceof Node\Stmt\If_) {
            $this->applyWhitelistGuards($stmt->cond, $state);
            $this->evalExpr($stmt->cond, $state);
            // 条件分支体按 may-路径走：体内赋值不覆盖污点（见 assignTo 合并），防止
            // `if ($x === '') { $x = 'default'; }` 清污漏报（评测集 syn-* 暴露的真实缺口）
            $state['condDepth']++;
            // M1.2b realpath 包含守卫：正向 str_starts_with/等值比较 realpath 结果 →
            // 标记来源变量 contained，方法内后续文件 Sink 命中该变量降为 SANITIZED 证据
            $this->applyContainmentGuards($stmt->cond, $state);
            // Q2 路径敏感净化：is_int/is_numeric/ctype_digit 守卫分支内按「整数化已确认」
            // 清 sql 档（§6.5.2 数字上下文强约束），仅作用于命中守卫的 then 分支，分支外保留
            $numericGuarded = $this->numericGuardVars($stmt->cond);
            // M1.2a preg_match 锚定白名单守卫：正向分支内生效；守卫子句形态
            // （if (!preg_match(白名单, $x)) { 终止 }）在 if 之后持续生效
            $patternGuarded = $this->patternGuardVars($stmt->cond);
            $negatedPatternGuarded = $this->negatedPatternGuardVars($stmt->cond);
            $guardClause = $negatedPatternGuarded !== []
                && $this->branchTerminates($stmt->stmts);
            $savedTainted = null;
            if ($numericGuarded !== [] || ($patternGuarded !== [] && !$guardClause)) {
                $savedTainted = $state['tainted'];
            }
            if ($numericGuarded !== []) {
                foreach ($numericGuarded as $key) {
                    $entry = $state['tainted'][$key] ?? null;
                    if ($entry === null) {
                        continue;
                    }
                    $kinds = array_values(array_diff($entry['kinds'], ['sql']));
                    if ($kinds === []) {
                        unset($state['tainted'][$key]);
                    } else {
                        $entry['kinds'] = $kinds;
                        $state['tainted'][$key] = $entry;
                    }
                }
            }
            if ($patternGuarded !== [] && !$guardClause) {
                $this->applyPatternGuards($patternGuarded, $state);
            }
            $this->walkStmts($stmt->stmts, $state);
            if ($savedTainted !== null) {
                $state['tainted'] = $savedTainted; // 分支结束恢复（守卫只在分支内成立）
            }
            if ($stmt->else !== null) {
                $this->walkStmts($stmt->else->stmts, $state);
            }
            foreach ($stmt->elseifs as $elseif) {
                $this->evalExpr($elseif->cond, $state);
                $this->walkStmts($elseif->stmts, $state);
            }
            if ($guardClause) {
                // 守卫子句（未通过校验即终止）：验证在 if 之后持续成立
                $this->applyPatternGuards($negatedPatternGuarded, $state);
            }
            $state['condDepth']--;
            return;
        }
        if ($stmt instanceof Node\Stmt\Foreach_) {
            $iter = $this->evalExpr($stmt->expr, $state);
            if ($stmt->valueVar instanceof Node\Expr\Variable && is_string($stmt->valueVar->name) && $iter['kinds'] !== []) {
                $this->taintFresh('$' . strtolower($stmt->valueVar->name), $iter['kinds'],
                    [['kind' => 'propagation', 'file' => $state['file'], 'line' => $stmt->getStartLine(),
                        'expr' => $this->snippet($stmt->expr)]], $state);
            }
            $this->walkStmts($stmt->stmts, $state);
            return;
        }
        if ($stmt instanceof Node\Stmt\Unset_) {
            foreach ($stmt->vars as $var) {
                $key = $this->varKeyOf($var);
                if ($key !== null) {
                    unset($state['tainted'][$key]);
                    $prefix = $key . '[';
                    foreach (array_keys($state['tainted']) as $k) {
                        if (is_string($k) && str_starts_with($k, $prefix)) {
                            unset($state['tainted'][$k]);
                        }
                    }
                }
            }
            return;
        }
        if ($stmt instanceof Node\Stmt\Global_) {
            // M-defect2：`global $g;` 声明——变量绑定为全局引用。登记声明集（赋值写穿透），
            // 并 may 读入引擎级全局存储现存污点（上下文不敏感：别的函数先写过即视为可能污点）
            foreach ($stmt->vars as $var) {
                if (!$var instanceof Node\Expr\Variable || !is_string($var->name)) {
                    continue;
                }
                $key = '$' . strtolower($var->name);
                $state['globalVars'][$key] = true;
                $this->globalTaintReaders[$key][(string) ($state['logicalId'] ?? '')] = true;
                $entry = $this->globalTaint[$key] ?? null;
                if ($entry !== null) {
                    $state['tainted'][$key] = ['kinds' => $entry['kinds'], 'trace' => $entry['trace']];
                }
            }
            return;
        }
        if ($stmt instanceof Node\Stmt\While_ || $stmt instanceof Node\Stmt\Do_ || $stmt instanceof Node\Stmt\For_) {
            if (property_exists($stmt, 'cond')) {
                $this->evalExprForList(is_array($stmt->cond) ? $stmt->cond : [$stmt->cond], $state);
            }
            $this->walkStmts($stmt->stmts, $state);
            return;
        }
        if ($stmt instanceof Node\Stmt\Switch_) {
            $this->evalExpr($stmt->cond, $state);
            foreach ($stmt->cases as $case) {
                $this->walkStmts($case->stmts, $state);
            }
            return;
        }
        if ($stmt instanceof Node\Stmt\TryCatch) {
            $this->walkStmts($stmt->stmts, $state);
            foreach ($stmt->catches as $catch) {
                $this->walkStmts($catch->stmts, $state);
            }
            if ($stmt->finally !== null) {
                $this->walkStmts($stmt->finally->stmts, $state);
            }
            return;
        }
        if ($stmt instanceof Node\Stmt\Return_ && $stmt->expr !== null) {
            $result = $this->evalExpr($stmt->expr, $state);
            if ($result['kinds'] !== []) {
                    $state['returnKinds'] = array_values(array_unique(array_merge(
                    $state['returnKinds'], $result['kinds'])));
            }
            if ($this->shouldReportControllerHtmlXss($stmt->expr, $result, $state)) {
                $this->checkSinkKinds(TaintRules::XSS_RULE, 'xss', $result, $state, $stmt->getStartLine(), $stmt->expr);
            }
            $this->collectReturnFlow($stmt->expr, $state);
            return;
        }
        if ($stmt instanceof Node\Stmt\Block) {
            $this->walkStmts($stmt->stmts, $state);
            return;
        }
    }

    /** @param list<Node\Expr> $exprs */
    private function evalExprForList(array $exprs, array &$state): void
    {
        foreach ($exprs as $expr) {
            $this->evalExpr($expr, $state);
        }
    }

    /**
     * return 语句的污点来源链：直接/拼接中的用户调用（returnCalls）与
     * 已赋值自调用的变量（varCallSources），供返回值污点 fixpoint 使用。
     */
    private function collectReturnFlow(Node\Expr $expr, array &$state): void
    {
        if ($expr instanceof Node\Expr\CallLike) {
            $callee = $this->calleeOf($expr, $state);
            if ($callee !== null) {
                $state['returnCalls'][] = $callee;
            }
            return;
        }
        if ($expr instanceof Node\Expr\Variable || $expr instanceof Node\Expr\PropertyFetch
            || $expr instanceof Node\Expr\NullsafePropertyFetch) {
            $key = $this->varKeyOf($expr);
            if ($key !== null && isset($state['varCallSources'][$key])) {
                foreach ($state['varCallSources'][$key] as $callee) {
                    $state['returnCalls'][] = $callee;
                }
            }
            return;
        }
        if ($expr instanceof Node\Expr\BinaryOp) {
            $this->collectReturnFlow($expr->left, $state);
            $this->collectReturnFlow($expr->right, $state);
            return;
        }
        if ($expr instanceof Node\Scalar\Encapsed) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\Expr) {
                    $this->collectReturnFlow($part, $state);
                }
            }
        }
    }

    /** 通用调用目标解析（赋值来源记录用；与 evalCall 的 resolveCallee 同口径）。 */
    private function calleeOf(Node\Expr $expr, array $state): ?string
    {
        if ($expr instanceof Node\Expr\FuncCall) {
            $name = $this->callName($expr, $state);
            return $name === null ? null : ($this->resolveCallees($expr, $name, $state)[0] ?? null);
        }
        if ($expr instanceof Node\Expr\StaticCall) {
            $method = $expr->name instanceof Node\Identifier ? $expr->name->toString() : $this->print($expr->name);
            return $this->resolveCallees($expr, $this->staticClassName($expr, $state) . '::' . $method, $state)[0] ?? null;
        }
        if ($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall) {
            $method = $expr->name instanceof Node\Identifier ? $expr->name->toString() : '';
            return $method !== '' ? ($this->resolveCallees($expr, '->' . $method, $state)[0] ?? null) : null;
        }
        return null;
    }

    /**
     * Q2 服务容器构造点：app(X::class) / App::make(X::class) / Container::get(X::class)（含 make()/resolve() 助手）
     * ——字面量 ClassConstFetch 实参返回类名，否则 null。
     */
    private function containerMakeClass(Node\Expr $expr): ?string
    {
        if (!$expr instanceof Node\Expr\FuncCall && !$expr instanceof Node\Expr\StaticCall) {
            return null;
        }
        $short = '';
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            $short = strtolower($expr->name->getLast());
            if (!in_array($short, ['app', 'resolve'], true)) {
                return null;
            }
        } elseif ($expr instanceof Node\Expr\StaticCall && $expr->class instanceof Node\Name) {
            $classShort = strtolower($expr->class->getLast());
            $method = $expr->name instanceof Node\Identifier ? strtolower($expr->name->toString()) : '';
            $isMake = ($classShort === 'app' && in_array($method, ['make'], true))
                || ($classShort === 'container' && in_array($method, ['get', 'make'], true));
            if (!$isMake) {
                return null;
            }
        } else {
            return null;
        }
        $args = CallArgs::of($expr);
        if (isset($args[0]) && $args[0]->value instanceof Node\Expr\ClassConstFetch
            && $args[0]->value->class instanceof Node\Name
            && !$args[0]->value->class->isSpecialClassName()) {
            return $args[0]->value->class->toString();
        }
        return null;
    }

    /** Q2 静态属性键：self/static/parent 解析当前类，ClassName::$x 类名小写归一。 */
    private function staticPropKey(Node\Expr\StaticPropertyFetch $node, array $state): ?string
    {
        if (!$node->name instanceof Node\VarLikeIdentifier) {
            return null;
        }
        $class = strtolower($this->staticClassNameOf($node->class, $state));
        if ($class === '') {
            return null;
        }
        return $class . '::$' . strtolower($node->name->toString());
    }

    /** 静态属性/调用的类名归一（self/static/parent → 当前类；Name 短名回退保持原样小写）。 */
    private function staticClassNameOf($class, array $state): string
    {
        if ($class instanceof Node\Name) {
            $text = $class->toString();
            if (in_array(strtolower($text), ['self', 'static'], true)) {
                return (string) ($state['class'] ?? '');
            }
            if (strtolower($text) === 'parent') {
                $current = strtolower(ltrim((string) ($state['class'] ?? ''), '\\'));
                $classSymbol = $this->index->classesByFqcn[$current] ?? null;
                if ($classSymbol === null && !str_contains($current, '\\')) {
                    $resolved = $this->index->classByShortName[$current] ?? null;
                    $classSymbol = $resolved !== null
                        ? ($this->index->classesByFqcn[$resolved] ?? null) : null;
                }
                return is_array($classSymbol) ? (string) ($classSymbol['parent'] ?? '') : '';
            }
            return $this->index->resolveTypeHintToFqcn($text, (string) ($state['class'] ?? ''));
        }
        return '';
    }

    /**
     * Q2 路径敏感净化：条件中的整数化守卫变量（is_int/is_numeric/ctype_digit/ctype_xdigit）。
     * @param Node\Expr $cond
     * @return list<string> 污点键（'$var'）
     */
    private function numericGuardVars(Node\Expr $cond): array
    {
        $keys = [];
        // `!is_numeric($x)` 是拒绝分支，不能证明 then 分支中的 `$x` 为数字。
        foreach ($this->flattenPositiveBool($cond) as $part) {
            if (!$part instanceof Node\Expr\FuncCall || !$part->name instanceof Node\Name) {
                continue;
            }
            $short = strtolower($part->name->getLast());
            if (!in_array($short, ['is_int', 'is_integer', 'is_long', 'is_numeric', 'ctype_digit', 'ctype_xdigit'], true)) {
                continue;
            }
            $args = CallArgs::of($part);
            if (!isset($args[0])) {
                continue;
            }
            $key = $this->varKeyOf($args[0]->value);
            if ($key !== null) {
                $keys[] = $key;
            }
        }
        return $keys;
    }

    /** in_array($x, [...], true) 严格白名单守卫：清全档并标记（§6.5.2 第 3 类强约束）。 */
    private function applyWhitelistGuards(Node\Expr $cond, array &$state): void
    {
        foreach ($this->flattenBool($cond) as $part) {
            if (!$part instanceof Node\Expr\FuncCall) {
                continue;
            }
            $name = $this->callName($part, $state);
            if ($name === null || strtolower($name) !== 'in_array') {
                continue;
            }
            $args = CallArgs::of($part);
            $strict = count($args) >= 3
                && $args[2]->value instanceof Node\Expr\ConstFetch
                && strtolower((string) $args[2]->value->name) === 'true';
            if (!$strict) {
                if (count($args) < 2 || !($args[1]->value instanceof Node\Expr\Array_)) {
                    continue;
                }
                // M1.2d 两参（松散）in_array 守卫：仅当白名单为全「非数字字符串字面量」
                // 数组时认可——PHP8 字符串↔字符串松散比较等价严格，无绕出面；
                // 白名单含数字/非常量元素时存在松散匹配绕过，保守不认可。
                // （buildadmin changeTerminalConfig 即两参形态，15380 消解样本）
                $allLiteralStrings = true;
                foreach ($args[1]->value->items as $item) {
                    if ($item === null
                        || !$item->value instanceof Node\Scalar\String_
                        || is_numeric($item->value->value)) {
                        $allLiteralStrings = false;
                        break;
                    }
                }
                if (!$allLiteralStrings) {
                    continue;
                }
            }
            $key = $this->varKeyOf($args[0]->value);
            if ($key !== null && isset($state['tainted'][$key])) {
                $state['sanitized'][$key] = true;
                unset($state['tainted'][$key]);
            }
        }
    }

    /**
     * M1.2a：preg_match 锚定白名单守卫变量（正向匹配形态）。
     * 模式需两端锚定且无任意符/交替/分组（isAnchoredWhitelistPattern）——then 分支内
     * 该变量按白名单语义视为已净化（全档清空、保留 SANITIZED 证据）。
     * @return array<string, true>
     */
    private function patternGuardVars(Node\Expr $cond): array
    {
        $keys = [];
        foreach ($this->flattenPositiveBool($cond) as $part) {
            if (!$part instanceof Node\Expr\FuncCall || !$part->name instanceof Node\Name) {
                continue;
            }
            if (strtolower($part->name->getLast()) !== 'preg_match') {
                continue;
            }
            $args = CallArgs::of($part);
            if (!isset($args[0]) || !isset($args[1])) {
                continue;
            }
            if (!$args[0]->value instanceof Node\Scalar\String_
                || !$this->isAnchoredWhitelistPattern($args[0]->value->value)) {
                continue;
            }
            $key = $this->varKeyOf($args[1]->value);
            if ($key !== null) {
                $keys[$key] = true;
            }
        }
        return $keys;
    }

    /** 锚定白名单模式：两端 ^...$ 锚定，无任意符（.）/交替（|）/分组（(）——匹配值只能由字符类/字面量构成。 */
    private function isAnchoredWhitelistPattern(string $pattern): bool
    {
        if (strlen($pattern) < 4) {
            return false;
        }
        $delim = $pattern[0];
        if (!in_array($delim, ['/', '#', '~', '!', '%', '+'], true)) {
            return false;
        }
        $end = strrpos($pattern, $delim);
        if ($end === false || $end === 0) {
            return false;
        }
        $body = substr($pattern, 1, $end - 1);
        if ($body === '' || str_contains(substr($pattern, $end + 1), 'e')) {
            return false;
        }
        if ($body[0] !== '^' || substr($body, -1) !== '$') {
            return false;
        }
        $inner = substr($body, 1, -1);
        if ($inner === '') {
            return false;
        }
        foreach (['.', '|', '('] as $forbidden) {
            if (str_contains($inner, $forbidden)) {
                return false;
            }
        }
        return true;
    }

    /** 守卫子句条件形态：!preg_match(...) 或 preg_match(...) === 0|false（未命中即终止）。 @return array<string, true> */
    private function negatedPatternGuardVars(Node\Expr $cond): array
    {
        if ($cond instanceof Node\Expr\BooleanNot) {
            return $this->patternGuardVars($cond->expr);
        }
        if ($cond instanceof Node\Expr\BinaryOp\Identical || $cond instanceof Node\Expr\BinaryOp\NotIdentical) {
            foreach ([$cond->left, $cond->right] as $side) {
                if ($side instanceof Node\Expr\FuncCall) {
                    $keys = $this->patternGuardVars($side);
                    if ($keys !== []) {
                        return $keys;
                    }
                }
            }
        }
        return [];
    }

    /** 分支终止判定（守卫子句）：throw/return/exit、$this->error|abort|fail|deny|halt、abort()/dd()。 */
    private function branchTerminates(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Throw_ || $stmt instanceof Node\Stmt\Return_) {
                return true;
            }
            if ($stmt instanceof Node\Stmt\Expression) {
                $expr = $stmt->expr;
                if ($expr instanceof Node\Expr\Exit_) {
                    return true;
                }
                if ($expr instanceof Node\Expr\MethodCall
                    && $expr->var instanceof Node\Expr\Variable
                    && is_string($expr->var->name)
                    && strtolower($expr->var->name) === 'this'
                    && $expr->name instanceof Node\Identifier
                    && in_array(strtolower($expr->name->toString()), ['error', 'abort', 'fail', 'deny', 'halt'], true)) {
                    return true;
                }
                if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name
                    && in_array(strtolower($expr->name->getLast()), ['abort', 'dd'], true)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * 应用白名单守卫：命中条目改为 kinds=[] 且 sanitized=原档位、sanitizers+='preg_match-whitelist'
     * （保留 trace 供 SANITIZED 证据行）。动态下标键（$data[*]）回退到基座键（foreach 全量校验主形态）。
     * @param array<string, true> $keys
     */
    private function applyPatternGuards(array $keys, array &$state): void
    {
        foreach (array_keys($keys) as $key) {
            $entry = $state['tainted'][$key] ?? null;
            if ($entry === null && str_contains($key, '[')) {
                $key = substr($key, 0, (int) strpos($key, '['));
                $entry = $state['tainted'][$key] ?? null;
            }
            if ($entry === null || ($entry['kinds'] ?? []) === []) {
                continue;
            }
            $entry['sanitized'] = array_values(array_unique(array_merge(
                (array) ($entry['sanitized'] ?? []), (array) $entry['kinds'])));
            $entry['sanitizers'] = array_values(array_unique(array_merge(
                (array) ($entry['sanitizers'] ?? []), ['preg_match-whitelist'])));
            $entry['kinds'] = [];
            $state['tainted'][$key] = $entry;
        }
    }

    /**
     * M1.2b realpath 包含守卫标记：正向 str_starts_with($g, $root)/strpos 形态或与
     * 允许根的等值比较，且 $g 曾被赋值为 realpath($x)（state.realpathOf）——
     * 标记来源变量键 contained，后续文件 Sink 命中该键时降为 SANITIZED 证据行。
     */
    private function applyContainmentGuards(Node\Expr $cond, array &$state): void
    {
        $realpathOf = $state['realpathOf'] ?? [];
        if ($realpathOf === []) {
            return;
        }
        foreach ($this->flattenPositiveBool($cond) as $part) {
            $guardKey = null;
            if ($part instanceof Node\Expr\FuncCall && $part->name instanceof Node\Name) {
                $short = strtolower($part->name->getLast());
                $args = CallArgs::of($part);
                if (in_array($short, ['str_starts_with', 'strpos'], true) && isset($args[0])) {
                    $guardKey = $this->varKeyOf($args[0]->value);
                }
            } elseif ($part instanceof Node\Expr\BinaryOp\Equal || $part instanceof Node\Expr\BinaryOp\Identical) {
                foreach ([$part->left, $part->right] as $side) {
                    $key = $this->varKeyOf($side);
                    if ($key !== null && isset($realpathOf[$key])) {
                        $guardKey = $key;
                        break;
                    }
                }
            }
            if ($guardKey !== null && isset($realpathOf[$guardKey])) {
                $originKey = $realpathOf[$guardKey];
                $state['contained'][$originKey] = true;
                if (str_contains($originKey, '[')) {
                    $state['contained'][substr($originKey, 0, (int) strpos($originKey, '['))] = true;
                }
            }
        }
    }

    /** M1.2b：Sink 实参是否处于 realpath 包含约束下（精确键 → 逐级剥离下标回退）。 */
    private function argUnderContainment(Node\Expr $argExpr, array $state): bool
    {
        $contained = $state['contained'] ?? [];
        if ($contained === []) {
            return false;
        }
        $key = $this->varKeyOf($argExpr);
        while ($key !== null) {
            if (isset($contained[$key])) {
                return true;
            }
            if (!str_contains($key, '[')) {
                break;
            }
            $key = substr($key, 0, (int) strrpos($key, '['));
        }
        return false;
    }

    /** @return list<Node\Expr> */
    private function flattenBool(Node\Expr $expr): array
    {
        if ($expr instanceof Node\Expr\BinaryOp\BooleanAnd || $expr instanceof Node\Expr\BinaryOp\BooleanOr) {
            return array_merge($this->flattenBool($expr->left), $this->flattenBool($expr->right));
        }
        if ($expr instanceof Node\Expr\BooleanNot) {
            // `!in_array($x, [...], true)` 守卫与正向形态同权
            return $this->flattenBool($expr->expr);
        }
        return [$expr];
    }

    /** @return list<Node\Expr> 只返回正向条件，排除 BooleanNot 子树。 */
    private function flattenPositiveBool(Node\Expr $expr): array
    {
        if ($expr instanceof Node\Expr\BinaryOp\BooleanAnd || $expr instanceof Node\Expr\BinaryOp\BooleanOr) {
            return array_merge($this->flattenPositiveBool($expr->left), $this->flattenPositiveBool($expr->right));
        }
        if ($expr instanceof Node\Expr\BooleanNot) {
            return [];
        }
        return [$expr];
    }

    // ---------------------------------------------------------------- 表达式层

    /**
     * 求值表达式污点：['kinds'=>活跃档, 'sanitized'=>被 Sanitizer 清除的档, 'sanitizers'=>链上 Sanitizer 函数名]。
     *
     * @return array{kinds: list<string>, sanitized: list<string>, sanitizers: list<string>}
     */
    private function evalExpr(?Node\Expr $node, array &$state): array
    {
        if ($node === null) {
            return ['kinds' => [], 'sanitized' => [], 'sanitizers' => []];
        }
        $clean = ['kinds' => [], 'sanitized' => [], 'sanitizers' => []];

        if ($node instanceof Node\Expr\ErrorSuppress) {
            // @ 抑制符只影响错误报告，不影响数据流：透传内层表达式，
            // 否则 @file_get_contents/@include/@unserialize 等 Sink 全部被跳过（靶场实测漏检根因）
            return $this->evalExpr($node->expr, $state);
        }
        if ($node instanceof Node\Expr\Variable && $node->name instanceof Node\Expr\Variable) {
            // $$name 可变变量（§6.5.1：标记 dynamic，不入 PROVEN/HIGH）：名字本身污点时，
            // 攻击者可控制读取哪个变量——值按可能污点保守处理，Sink 处降级 CANDIDATE
            $inner = $this->evalExpr($node->name, $state);
            if ($inner['kinds'] !== []) {
                $dyn = $this->result(self::KINDS);
                $dyn['dynamic'] = true;
                return $dyn;
            }
            return $clean;
        }
        if ($node instanceof Node\Expr\Variable && is_string($node->name)) {
            $key = '$' . strtolower($node->name);
            if (in_array(strtolower($node->name), TaintRules::SUPER_GLOBALS, true)) {
                return $this->result(self::KINDS); // 超全局 Source（数组粗粒度）
            }
            if (isset($state['tainted'][$key])) {
                $entry = $state['tainted'][$key];
                $read = [
                    'kinds' => $entry['kinds'],
                    'sanitized' => $entry['sanitized'] ?? [],
                    'sanitizers' => $entry['sanitizers'] ?? [],
                ];
                if (!empty($entry['dynamic'])) {
                    $read['dynamic'] = true;
                }
                return $read;
            }
            // 数组粗粒度聚合（§6.5.1：任一元素污点污染整个数组）：字面槽分槽赋值后，
            // 整组读（跨方法传参主形态 $svc->handle($details)）取首个槽污点
            $prefix = $key . '[';
            foreach ($state['tainted'] as $slotKey => $slot) {
                if (is_string($slotKey) && str_starts_with($slotKey, $prefix)) {
                    $read = [
                        'kinds' => $slot['kinds'],
                        'sanitized' => $slot['sanitized'] ?? [],
                        'sanitizers' => $slot['sanitizers'] ?? [],
                    ];
                    if (!empty($slot['dynamic'])) {
                        $read['dynamic'] = true;
                    }
                    return $read;
                }
            }
            // M-defect2：`global $g` 声明变量的 may 读——本作用域未赋值时并引擎级全局存储
            if (isset($state['globalVars'][$key]) && isset($this->globalTaint[$key])) {
                return $this->result($this->globalTaint[$key]['kinds']);
            }
            // M-defect2：extract($_GET) 之后当前作用域的未知变量读取按污点 may 处理
            //（键集合静态不可枚举）；形参/闭包形参在 extractedSkip 白名单内不受影响
            if ($state['extractedTaint'] !== null && !isset($state['extractedSkip'][$key])) {
                return $this->result($state['extractedTaint']);
            }
            return $clean;
        }
        if ($node instanceof Node\Expr\ArrayDimFetch) {
            // $_FILES[...]['tmp_name']：服务端生成的临时路径（/tmp/phpXXXX），非攻击者可控；
            // name/type 等其余下标仍按污点处理（评测集 syn-safe-unsafe-file-upload 暴露的误报）
            if ($this->isFilesTmpName($node)) {
                return $clean;
            }
            // M-defect2：$GLOBALS['key'] 精确键读经引擎级全局存储（写入穿透点回读 +
            // 其他作用域 `global`/$GLOBALS 写入可见）；动态键读回退超全局粗粒度
            $globalsDim = $this->globalsDimLiteral($node);
            if ($globalsDim !== null) {
                if ($globalsDim === '*') {
                    // 动态键读：键表达式本身污点（攻击者选键，可命中 _get 等）→ 粗粒度；
                    // 否则仅并入动态键写入标记（$globals[*]）污点
                    $dimKinds = isset($node->dim) ? $this->evalExpr($node->dim, $state)['kinds'] : [];
                    $kinds = array_merge(
                        $dimKinds !== [] ? self::KINDS : [],
                        $this->globalTaint['$globals[*]']['kinds'] ?? []
                    );
                    return $this->result($kinds);
                }
                $storeKey = '$' . strtolower($globalsDim);
                $this->globalTaintReaders[$storeKey][(string) ($state['logicalId'] ?? '')] = true;
                if (isset($this->globalTaint[$storeKey])) {
                    return $this->result($this->globalTaint[$storeKey]['kinds']);
                }
                // 键名即超全局（$GLOBALS['_GET']）→ 粗粒度 Source；其余未跟踪键不合成污点
                //（避免 $GLOBALS['db'] 等常规容器读取全量误报；写入面已被存储接管）
                if (in_array(strtolower($globalsDim), TaintRules::SUPER_GLOBALS, true)) {
                    return $this->result(self::KINDS);
                }
                return $clean;
            }
            // 下标敏感读取：基座语义（超全局 Source/接收者污点/整组键，不含槽聚合）∪ 槽位路径污染
            $kinds = $this->wholeVarKinds($node->var, $state);
            $key = $this->varKeyOf($node);
            if ($key !== null) {
                $kinds = array_merge($kinds, $this->readPathTaint($key, $state));
            }
            return $this->result($kinds);
        }
        if ($node instanceof Node\Expr\Array_) {
            // 数组字面量：任意元素污染 → 整值污染（元素级精度在 assignTo 分槽处理）
            $kinds = [];
            $sanitized = [];
            $sanitizers = [];
            foreach ($node->items as $item) {
                if ($item === null) {
                    continue;
                }
                if ($item->key !== null) {
                    $this->evalExpr($item->key, $state);
                }
                $res = $this->evalExpr($item->value, $state);
                $kinds = array_merge($kinds, $res['kinds']);
                $sanitized = array_merge($sanitized, $res['sanitized']);
                $sanitizers = array_merge($sanitizers, $res['sanitizers'] ?? []);
            }
            return ['kinds' => array_values(array_unique($kinds)),
                'sanitized' => array_values(array_unique($sanitized)),
                'sanitizers' => array_values(array_unique($sanitizers))];
        }
        if ($node instanceof Node\Expr\StaticPropertyFetch) {
            // Q2 静态属性（§6.5.1 二期遗留）：self::$x / ClassName::$x 跨方法污点槽（引擎级）
            $key = $this->staticPropKey($node, $state);
            if ($key !== null) {
                $this->staticPropReaders[$key][(string) ($state['logicalId'] ?? '')] = true;
            }
            if ($key !== null && isset($this->staticPropTaint[$key])) {
                $entry = $this->staticPropTaint[$key];
                $read = ['kinds' => $entry['kinds'], 'sanitized' => [], 'sanitizers' => []];
                if (!empty($entry['dynamic'])) {
                    $read['dynamic'] = true;
                }
                return $read;
            }
            return $clean;
        }
        if ($node instanceof Node\Expr\PropertyFetch || $node instanceof Node\Expr\NullsafePropertyFetch) {
            $key = strtolower($this->print($node));
            if (isset($state['tainted'][$key])) {
                return $this->result($state['tainted'][$key]['kinds']);
            }
            return $this->result($this->evalExpr($node->var, $state)['kinds']);
        }
        if ($node instanceof Node\Scalar\Encapsed) {
            $kinds = [];
            $sanitized = [];
            $sanitizers = [];
            foreach ($node->parts as $part) {
                if ($part instanceof Node\Expr) {
                    $res = $this->evalExpr($part, $state);
                    $kinds = array_merge($kinds, $res['kinds']);
                    $sanitized = array_merge($sanitized, $res['sanitized']);
                    $sanitizers = array_merge($sanitizers, $res['sanitizers'] ?? []);
                }
            }
            return ['kinds' => array_values(array_unique($kinds)),
                'sanitized' => array_values(array_unique($sanitized)),
                'sanitizers' => array_values(array_unique($sanitizers))];
        }
        if ($node instanceof Node\Expr\BinaryOp) {
            $left = $this->evalExpr($node->left, $state);
            $right = $this->evalExpr($node->right, $state);
            return [
                'kinds' => array_values(array_unique(array_merge($left['kinds'], $right['kinds']))),
                'sanitized' => array_values(array_unique(array_merge($left['sanitized'], $right['sanitized']))),
                'sanitizers' => array_values(array_unique(array_merge(
                    $left['sanitizers'] ?? [], $right['sanitizers'] ?? []))),
            ];
        }
        if ($node instanceof Node\Expr\Assign || $node instanceof Node\Expr\AssignRef) {
            $result = $this->evalExpr($node->expr, $state);
            $this->assignTo($node->var, $node->expr, $result, $state, $node->getStartLine());
            // M1.2b：$g = realpath($x) 登记（包含检查守卫的来源映射）
            if ($node->expr instanceof Node\Expr\FuncCall
                && $node->expr->name instanceof Node\Name
                && strtolower($node->expr->name->getLast()) === 'realpath') {
                $rArgs = CallArgs::of($node->expr);
                $guardKey = $this->varKeyOf($node->var);
                $originKey = isset($rArgs[0]) ? $this->varKeyOf($rArgs[0]->value) : null;
                if ($guardKey !== null && $originKey !== null) {
                    $state['realpathOf'][$guardKey] = $originKey;
                }
            }
            return $result;
        }
        if ($node instanceof Node\Expr\AssignOp) {
            $left = $this->evalExpr($node->var, $state);
            $right = $this->evalExpr($node->expr, $state);
            $merged = [
                'kinds' => array_values(array_unique(array_merge($left['kinds'], $right['kinds']))),
                'sanitized' => array_values(array_unique(array_merge($left['sanitized'], $right['sanitized']))),
                'sanitizers' => array_values(array_unique(array_merge(
                    $left['sanitizers'] ?? [], $right['sanitizers'] ?? []))),
            ];
            $this->assignTo($node->var, $node->expr, $merged, $state, $node->getStartLine());
            return $merged;
        }
        if ($node instanceof Node\Expr\Cast\Int_ || $node instanceof Node\Expr\Cast\Double) {
            $inner = $this->evalExpr($node->expr, $state);
            return [
                'kinds' => array_values(array_diff($inner['kinds'], ['sql'])),
                'sanitized' => in_array('sql', $inner['kinds'], true) ? ['sql'] : [],
                'sanitizers' => in_array('sql', $inner['kinds'], true)
                    ? array_values(array_unique(array_merge(
                        $inner['sanitizers'] ?? [],
                        [$node instanceof Node\Expr\Cast\Int_ ? '(int)' : '(float)'])))
                    : ($inner['sanitizers'] ?? []),
            ];
        }
        if ($node instanceof Node\Expr\FuncCall) {
            return $this->evalCall($node, $this->callName($node, $state) ?? '', $state);
        }
        if ($node instanceof Node\Expr\StaticCall) {
            $method = $node->name instanceof Node\Identifier ? $node->name->toString() : $this->print($node->name);
            return $this->evalCall($node, $this->staticClassName($node, $state) . '::' . $method, $state);
        }
        if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            $method = $node->name instanceof Node\Identifier ? $node->name->toString() : $this->print($node->name);
            if ($node->name instanceof Node\Expr\Variable && is_string($node->name->name)) {
                $lit = $state['stringLiterals']['$' . strtolower($node->name->name)] ?? null;
                if (is_string($lit) && $lit !== '') {
                    $method = $lit;
                }
            }
            if ($this->isRequestSource($node->var, $method)) {
                return $this->result(self::KINDS);
            }
            return $this->evalCall($node, '->' . $method, $state);
        }
        if ($node instanceof Node\Expr\Include_) {
            // include/require 是表达式节点（Stmt\Expression 包裹），变量路径即文件包含 Sink
            $result = $this->evalExpr($node->expr, $state);
            $this->checkSinkKinds($this->rule('php-file-inclusion', 'FILE_INCLUSION', 'high'), 'file', $result, $state, $node->getStartLine(), $node->expr);
            // TODO-066（ADR-D）：字面量可解析路径 → 被包含文件顶层语句在包含点作用域内联。
            // PHP 语义：函数内 include 共享局部作用域——state 引用传递（赋值写回包含者，
            // may 语义不恢复）；被包含文件顶层 return 值成为本表达式值（config 形态流回）。
            // returnKinds/varCallSources 现场隔离：被包含文件 return 不进包含者 returnsTaint。
            $target = IncludePathResolver::resolve(
                $node->expr,
                (string) ($state['file'] ?? ''),
                $this->projectPath
            );
            if ($target !== null
                && !in_array($target, $state['includeChain'] ?? [], true)
                && count($state['includeChain'] ?? []) < self::INCLUDE_INLINE_MAX_DEPTH) {
                $stmts = $this->includeTopLevels[$target] ?? null;
                if ($stmts !== null) {
                    $savedReturnKinds = $state['returnKinds'];
                    $savedVarCalls = $state['varCallSources'];
                    $state['returnKinds'] = [];
                    $state['varCallSources'] = [];
                    $state['includeChain'][] = $target;
                    // ADR-B：file/line 归属被包含文件真实位置；logicalId 保持包含者（栈语义）
                    $savedFile = $state['file'];
                    $state['file'] = $target;
                    $this->walkStmts($stmts, $state);
                    $state['file'] = $savedFile;
                    array_pop($state['includeChain']);
                    $returned = $state['returnKinds'];
                    $state['returnKinds'] = $savedReturnKinds;
                    $state['varCallSources'] = $savedVarCalls;
                    if ($returned !== []) {
                        $result['kinds'] = array_values(array_unique(array_merge($result['kinds'], $returned)));
                    }
                }
            }
            return $result;
        }
        if ($node instanceof Node\Expr\Eval_) {
            $result = $this->evalExpr($node->expr, $state);
            // §7.3：eval「Sink 命中即报」——sinkHit 标记使无污点形态产出 CANDIDATE
            $this->checkSinkKinds(
                ['rule' => 'php-code-execution', 'type' => 'CODE_EXECUTION', 'severity' => 'critical', 'sinkHit' => true],
                'generic', $result, $state, $node->getStartLine(), $node->expr
            );
            return $result;
        }
        if ($node instanceof Node\Expr\ShellExec) {
            $kinds = [];
            foreach ($node->parts ?? [] as $part) {
                if ($part instanceof Node\Expr) {
                    $kinds = array_merge($kinds, $this->evalExpr($part, $state)['kinds']);
                }
            }
            $result = $this->result($kinds);
            $this->checkSinkKinds($this->rule('php-command-injection', 'COMMAND_INJECTION', 'critical'), 'cmd', $result, $state, $node->getStartLine(), $node);
            return $result;
        }
        if ($node instanceof Node\Expr\Print_) {
            $result = $this->evalExpr($node->expr, $state);
            $this->checkSinkKinds(TaintRules::XSS_RULE, 'xss', $result, $state, $node->getStartLine(), $node->expr);
            return $result;
        }
        if ($node instanceof Node\Expr\Ternary) {
            $this->evalExpr($node->cond, $state);
            return $this->result(array_merge(
                $this->evalExpr($node->if, $state)['kinds'],
                $this->evalExpr($node->else, $state)['kinds']
            ));
        }
        if ($node instanceof Node\Expr\Coalesce) {
            return $this->result(array_merge(
                $this->evalExpr($node->left, $state)['kinds'],
                $this->evalExpr($node->right, $state)['kinds']
            ));
        }
        if ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFunction) {
            // §6.5.1「闭包 use 捕获：捕获即传播」+ T-02 注册与形参绑定：
            // 定义点注册确定性 closureId（调用点经 closureOf 合成 pseudo-callee 复用 Phase B，
            // HOF 字面量回调经 paramTaint 内联绑定）；缺省 paramTaint=[] 即「调用点不可知」
            // 的保守无污点形态（fixture closure/param-clean.php 锁定 registry-miss 守卫）
            $this->runClosure($node, $state);
            return $clean;
        }
        return $clean;
    }

    /**
     * 闭包体内联近似分析（evalExpr 闭包分支与 T-02 绑定共用）。
     *
     * Closure 按 use 白名单带入捕获变量污点（含数组槽前缀），未捕获的外层污点按
     * PHP 作用域语义不可见；ArrowFunction 按值自动捕获全量带入；use (&$x) 引用捕获
     * 闭包内赋值经 may-union 写回外层（Q2）；findings/callSites 与外层共享。
     * T-02：paramTaint 非空时注入形污点到形参（闭包形参不再恒为无污点），并同时
     * 注册引擎级 closureDefs（closureId 确定性派生：宿主 logicalId + 起始行）。
     *
     * @param array<string, array{kinds: list<string>, trace: list<array<string, mixed>>, sanitizers?: list<string>}> $paramTaint
     */
    private function runClosure(Node\Expr\Closure|Node\Expr\ArrowFunction $node, array &$state, array $paramTaint = []): void
    {
        $closureId = $this->closureIdOf($node, $state);
        $this->closureDefs[$closureId] = [
            'node' => $node,
            'file' => (string) $state['file'],
            'class' => $state['class'] ?? null,
            'enclosing' => (string) ($state['logicalId'] ?? ''),
        ];
        $closureState = $state;
        // M-defect2：闭包形参不受宿主 extract 污染面影响（形参符号表优先）
        foreach ($node->params as $param) {
            if ($param instanceof Node\Param
                && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                $closureState['extractedSkip']['$' . strtolower($param->var->name)] = true;
            }
        }
        // TODO-065 批次 B（ADR-2）：闭包形参类型注入 varTypes（形参遮蔽同名）——
        // 与图侧 pushClosureScope 同规则；修复前闭包内 `$s->method()` 接收者
        // 类型不可知 → 调用链断（HOF 形参接收者的跨方法传播漏检）
        foreach ($node->params as $param) {
            if ($param instanceof Node\Param
                && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)
                && $param->type instanceof Node\Name && !$param->type->isSpecialClassName()) {
                $closureState['varTypes']['$' . strtolower($param->var->name)]
                    = $this->index->resolveTypeHintToFqcn($param->type->toString(), $state['class'] ?? null);
            }
        }
        if ($node instanceof Node\Expr\Closure) {
            // M-defect2：显式 use 白名单语义——宿主 extract 污染面不进闭包
            //（未 use 变量在闭包作用域内未定义）；捕获污点已由 kept 带入
            $closureState['extractedTaint'] = null;
            $captured = [];
            $byRefKeys = [];
            foreach ($node->uses as $use) {
                if ($use->var instanceof Node\Expr\Variable && is_string($use->var->name)) {
                    $key = '$' . strtolower($use->var->name);
                    $captured[$key] = true;
                    if ($use->byRef) {
                        // Q2 引用捕获回写：闭包内赋值经 may-union 写回外层
                        $byRefKeys[] = $key;
                    }
                }
            }
            $kept = [];
            if ($captured !== []) {
                foreach ($state['tainted'] as $key => $value) {
                    $base = explode('[', (string) $key)[0];
                    if (isset($captured[$base])) {
                        $kept[$key] = $value;
                    }
                }
            }
            $closureState['tainted'] = $kept;
        }
        foreach ($node->params as $param) {
            if ($param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                unset($closureState['tainted']['$' . strtolower($param->var->name)]);
            }
        }
        // T-02 形参绑定：paramTaint 注入（HOF 数据实参 / 调用点实参）
        foreach ($paramTaint as $key => $entry) {
            $closureState['tainted'][$key] = $entry;
        }
        $closureState['findings'] = &$state['findings'];
        $closureState['callSites'] = &$state['callSites'];
        if ($node instanceof Node\Expr\Closure) {
            $this->walkStmts($node->stmts, $closureState);
            // Q2 引用捕获回写：use (&$x) 的闭包体赋值 may-union 回外层（执行时机未知，保守合并）
            foreach ($byRefKeys as $key) {
                $inner = $closureState['tainted'][$key] ?? null;
                $outer = $state['tainted'][$key] ?? null;
                if ($inner === null) {
                    continue;
                }
                if ($outer === null) {
                    $state['tainted'][$key] = $inner;
                } else {
                    $state['tainted'][$key] = [
                        'kinds' => array_values(array_unique(array_merge($outer['kinds'], $inner['kinds']))),
                        'trace' => $outer['trace'] !== [] ? $outer['trace'] : $inner['trace'],
                        'sanitized' => array_values(array_unique(array_merge(
                            (array) ($outer['sanitized'] ?? []), (array) ($inner['sanitized'] ?? [])))),
                        'sanitizers' => array_values(array_unique(array_merge(
                            (array) ($outer['sanitizers'] ?? []), (array) ($inner['sanitizers'] ?? [])))),
                    ];
                }
            }
        } else {
            $this->evalExpr($node->expr, $closureState);
        }
        unset($closureState['findings'], $closureState['callSites']);
    }

    /**
     * T-02 确定性 closureId：宿主 logicalId + '::closure@起始行'；同宿主同行多闭包
     * 以 #2/#3 消歧（节点身份比较，跨阶段重注册稳定）。
     */
    private function closureIdOf(Node\Expr\Closure|Node\Expr\ArrowFunction $node, array $state): string
    {
        $base = ((string) ($state['logicalId'] ?? '')) . '::closure@' . $node->getStartLine();
        $existing = $this->closureDefs[$base] ?? null;
        if ($existing === null || $existing['node'] === $node) {
            return $base;
        }
        $i = 2;
        while (true) {
            $candidate = $base . '#' . $i;
            $existing = $this->closureDefs[$candidate] ?? null;
            if ($existing === null || $existing['node'] === $node) {
                return $candidate;
            }
            $i++;
        }
    }

    /**
     * T-02 闭包 pseudo-callee 合成：按需把闭包定义包装为可分析的 callable
     * （ArrowFunction 体包装为 return 表达式）。logicalId 落宿主方法——finding
     * 的图候选过滤与入口可达性均按宿主口径（闭包无图边，落闭包自身 Id 会恒 NOT_REACHABLE）。
     */
    private function ensureClosureCallable(string $closureId): bool
    {
        if (isset($this->callables[$closureId])) {
            return true;
        }
        $def = $this->closureDefs[$closureId] ?? null;
        if ($def === null) {
            return false;
        }
        $node = $def['node'];
        if ($node instanceof Node\Expr\Closure) {
            $stmts = $node->stmts ?? [];
        } elseif ($node->expr !== null) {
            $stmts = [new Node\Stmt\Return_($node->expr)];
        } else {
            $stmts = [];
        }
        $params = [];
        foreach ($node->params as $param) {
            $params[] = $param instanceof Node\Param
                && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)
                ? $param->var->name : null;
        }
        $this->callables[$closureId] = [
            'node' => new Node\Stmt\ClassMethod('closure', [
                'params' => $node->params,
                'stmts' => $stmts,
            ]),
            'file' => $def['file'],
            'class' => $def['class'],
            'name' => 'closure',
            'visibility' => 'private',
            'params' => $params,
            'logicalId' => $def['enclosing'],
        ];
        return true;
    }

    /**
     * T-02 高阶函数回调绑定：数据实参污点 → 回调首形参。
     * 闭包字面量回调走 runClosure 内联绑定（携带宿主 state，use 捕获语义保留）；
     * 'func' 字符串字面量回调按用户函数目标登记 Phase B 调用点。
     *
     * @param array{kinds: list<string>, sanitized?: list<string>, sanitizers?: list<string>, trace?: list<array<string, mixed>>} $dataResult
     */
    private function bindHofCallback(
        Node\Expr\CallLike $call,
        Node\Expr $callback,
        array $dataResult,
        Node\Expr $dataExpr,
        array &$state
    ): void {
        $origin = $dataResult['trace'] ?? [];
        if ($origin === []) {
            $origin = $this->exprOriginTrace($dataExpr, $state);
        }
        $paramTrace = array_merge($origin, [[
            'kind' => 'param',
            'file' => $state['file'],
            'line' => $call->getStartLine(),
            'expr' => $this->snippet($call),
            'logicalId' => $state['logicalId'],
        ]]);
        if ($callback instanceof Node\Expr\Closure || $callback instanceof Node\Expr\ArrowFunction) {
            foreach ($callback->params as $param) {
                if ($param instanceof Node\Param
                    && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                    $this->runClosure($callback, $state, [
                        '$' . strtolower($param->var->name) => [
                            'kinds' => $dataResult['kinds'],
                            'sanitizers' => $dataResult['sanitizers'] ?? [],
                            'trace' => $paramTrace,
                        ],
                    ]);
                    return; // 只绑首形参（HOF 回调主语义）
                }
            }
            return; // 无参回调：无绑定面
        }
        if ($callback instanceof Node\Scalar\String_) {
            $id = $this->index->resolveFunctionTarget($callback->value);
            if ($id !== null && isset($this->callables[$id])) {
                $state['callSites'][] = [
                    'callee' => $id,
                    'args' => [[
                        'index' => 0,
                        'kinds' => $dataResult['kinds'],
                        'sanitizers' => $dataResult['sanitizers'] ?? [],
                        'trace' => $paramTrace,
                    ]],
                    'trace' => [],
                    'file' => $state['file'],
                    'line' => $call->getStartLine(),
                    'expr' => $this->snippet($call),
                    'callerLogicalId' => $state['logicalId'],
                ];
            }
        }
    }

    /**
     * 调用求值：Source / Sanitizer / Sink / 用户调用边 / 透传。
     *
     * @return array{kinds: list<string>, sanitized: list<string>, sanitizers: list<string>}
     */
    private function evalCall(Node\Expr\CallLike $node, string $target, array &$state): array
    {
        $this->checkCallSinks($node, $target, $state);

        $nameLower = strtolower($target);
        $short = str_contains($nameLower, '::') ? substr($nameLower, strrpos($nameLower, '::') + 2) : ltrim($nameLower, '->');

        // Source：框架输入全局函数（request()/input()/param()）；
        // 用户自定义同名函数遮蔽时降级为普通调用（不误当框架 Source）。
        // T-04 文件级遮蔽：按 PHP 函数解析序（同命名空间 → 全局）以调用文件判定，
        // 不再按项目级名字存在性误杀其他文件的框架 Source
        // TODO-205/P1：CLI 条件源——fgets(STDIN)/stream_get_contents(STDIN) 族（实参含 STDIN
        // 常量才为源；fgets($fh) 普通文件读按普通调用处理，kind 归 UNKNOWN 档 CLI 输入面）
        if (in_array($short, TaintRules::STDIN_SOURCE_CALLS, true)) {
            foreach (CallArgs::of($node) as $arg) {
                if ($arg->value instanceof Node\Expr\ConstFetch
                    && strtolower((string) $arg->value->name) === 'stdin') {
                    return $this->result(self::KINDS);
                }
            }
        }
        if (in_array($short, TaintRules::SOURCE_FUNCTIONS, true)) {
            $shadowed = $this->index->resolveFunctionTargetFor((string) $state['file'], $target);
            if ($shadowed === null || !isset($this->callables[$shadowed])
                || $this->isFrameworkHelperFile((string) ($this->callables[$shadowed]['file'] ?? ''))) {
                return $this->result(self::KINDS);
            }
        }
        // 已知标量变换：返回值非攻击者可控载荷，污点在此截断。
        // M1.3：截断不再静默——带污点实参时返回 sanitized 档 + 变换名，Sink 命中处
        // 产出 SANITIZED 证据行（verdictSanitized 可见化）
        if (in_array($short, TaintRules::SAFE_TRANSFORMS, true)) {
            $transformedKinds = [];
            foreach (CallArgs::of($node) as $arg) {
                $transformedKinds = array_merge($transformedKinds, $this->evalExpr($arg->value, $state)['kinds']);
            }
            $transformedKinds = array_values(array_unique($transformedKinds));
            if ($transformedKinds === []) {
                return ['kinds' => [], 'sanitized' => [], 'sanitizers' => []];
            }
            return ['kinds' => [], 'sanitized' => $transformedKinds, 'sanitizers' => [$short]];
        }
        // php://input 直读
        if ($short === 'file_get_contents') {
            $args = CallArgs::of($node);
            if (isset($args[0]) && $args[0]->value instanceof Node\Scalar\String_
                && str_contains($args[0]->value->value, 'php://input')) {
                return $this->result(self::KINDS);
            }
        }

        // M-defect1 展开实参静态展开（仅字面量数组可确定）：展开后序列与 argResults 同构，
        // 命名/位置槽位绑定基于此序列；不可确定的展开保留 unpack 标记（bindArgsToParams 保守处理）
        $nodeArgs = CallArgs::of($node);
        $effectiveArgs = [];
        foreach ($nodeArgs as $sourceIndex => $arg) {
            if ($arg->unpack) {
                $expanded = CallArgs::expandLiteralArray($arg->value);
                if ($expanded === null) {
                    $effectiveArgs[] = ['arg' => $arg, 'unknownUnpack' => true];
                } else {
                    foreach ($expanded as $expandedArg) {
                        $effectiveArgs[] = ['arg' => $expandedArg, 'unknownUnpack' => false];
                    }
                }
                continue;
            }
            $effectiveArgs[] = ['arg' => $arg, 'unknownUnpack' => false];
        }
        $argResults = [];
        foreach ($effectiveArgs as $entry) {
            $argResults[] = $this->evalExpr($entry['arg']->value, $state);
        }
        $unionKinds = [];
        $unionSanitized = [];
        $unionSanitizers = [];
        foreach ($argResults as $res) {
            $unionKinds = array_merge($unionKinds, $res['kinds']);
            $unionSanitized = array_merge($unionSanitized, $res['sanitized']);
            $unionSanitizers = array_merge($unionSanitizers, $res['sanitizers'] ?? []);
        }
        // T-05 实参透传快照：参数档位摘要命中时以「实参档 ∩ 幸存档」替换该部分
        $argUnion = $unionKinds;

        // Sanitizer：只清对应档，其余透传（§6.5.2）
        $context = TaintRules::sanitizerContext($short);
        if ($context !== null && $unionKinds !== []) {
            $cleared = match ($context) {
                'numeric' => 'sql',
                'filterNumeric' => $this->isNumericFilter($node) ? 'sql' : null,
                'xss' => 'xss',
                'cmd' => 'cmd',
                'file' => 'file',
                default => null,
            };
            if ($cleared !== null) {
                $unionSanitized[] = $cleared;
                $unionKinds = array_values(array_diff($unionKinds, [$cleared]));
                // 登记函数名（§15.2 Sanitizer 判断展示：生效名单/未覆盖名单共用此字段）
                $unionSanitizers[] = $short;
            }
        }

        // M-defect2 extract($arr)：$arr 带源（如 extract($_GET)）时当前作用域的未知变量
        // 读取按污点 may 处理（extract 将数组键导入符号表，键集合静态不可枚举）。
        // 无实参污点不标记（extract($clean) 不合成污点）。
        if ($short === 'extract' && $unionKinds !== []) {
            $state['extractedTaint'] = array_values(array_unique(array_merge(
                (array) ($state['extractedTaint'] ?? []), $unionKinds)));
        }

        // M1.2c 点号归一净化：str_replace('.', '/', $path) / str_replace(['.','/','\\','_'], '/', $path)
        // —— 所有 '.' 被替换为 '/'，'..' 穿越形态不可能存活（buildadmin Helper::parseNameData
        // 的路径归一，15378 消解样本）。仅认可 replace='/' 且 search 全为单字符分隔符字面量。
        if ($short === 'str_replace' && $unionKinds !== []) {
            $normalizeArgs = CallArgs::of($node);
            if (count($normalizeArgs) >= 3) {
                $searchArg = $normalizeArgs[0]->value;
                $replaceArg = $normalizeArgs[1]->value;
                $isDotNormalize = false;
                $isSeparatorReplace = ($replaceArg instanceof Node\Scalar\String_
                        && in_array($replaceArg->value, ['/', '\\'], true))
                    || ($replaceArg instanceof Node\Expr\ConstFetch
                        && $replaceArg->name->getLast() === 'DIRECTORY_SEPARATOR');
                if ($isSeparatorReplace) {
                    if ($searchArg instanceof Node\Scalar\String_ && $searchArg->value === '.') {
                        $isDotNormalize = true;
                    } elseif ($searchArg instanceof Node\Expr\Array_) {
                        $isDotNormalize = true;
                        foreach ($searchArg->items as $item) {
                            if ($item === null
                                || !$item->value instanceof Node\Scalar\String_
                                || strlen($item->value->value) !== 1
                                || !in_array($item->value->value, ['.', '/', '\\', '_'], true)) {
                                $isDotNormalize = false;
                                break;
                            }
                        }
                    }
                }
                if ($isDotNormalize) {
                    $unionSanitized[] = 'file';
                    $unionKinds = array_values(array_diff($unionKinds, ['file']));
                    $unionSanitizers[] = 'str_replace-dot-normalize';
                }
            }
        }

        // 接收者污点透传（$tainted->format() 等，对象粗粒度）
        if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            $unionKinds = array_merge($unionKinds, $this->evalExpr($node->var, $state)['kinds']);
        }

        // 用户调用边：解析被调方并登记污点实参（Phase B 输入）。
        // M-P1：实例调用经类型推断可解析出多目标（接口实现并集/动态名候选），may 语义全登记；
        // call_user_func 数据实参从 index 1 起（index 0 是目标 spec）；__call 兜底目标的数据实参
        // 落入第二形参 $args（$obj->m($x) => __call('m', [$x])）
        $callees = $this->resolveCallees($node, $target, $state);
        if ($callees === []) {
            $callees = $this->calleesFromResolvedFacts(
                (string) ($state['logicalId'] ?? ''),
                $node->getStartLine()
            );
        }
        $nodeShort = $node instanceof Node\Expr\FuncCall ? $this->callShortName($node, $state) : '';
        $isDispatch = $node instanceof Node\Expr\FuncCall
            && in_array($nodeShort, ['call_user_func', 'call_user_func_array'], true);
        // T-03 Reflection invoke：invoke(obj|null, ...args) 数据实参从 index 1 起
        $isReflectionInvoke = $node instanceof Node\Expr\MethodCall
            && $node->name instanceof Node\Identifier
            && in_array(strtolower($node->name->toString()), ['invoke', 'invokeargs'], true);
        foreach ($callees as $callee) {
            if (!isset($this->callables[$callee])) {
                continue;
            }
            $magicCall = $this->isMagicCallCallee($callee);
            $meta = $this->callables[$callee];
            // M-defect1 实参槽位绑定：命名实参按名、展开实参按展开序；magic/dispatch/
            // Reflection 的下标偏移语义不变（固定槽位逐实参偏移，不走槽位绑定）。
            // 注意 dispatch/Reflection 形态下 target spec 实参（index 0）本就不是被调方
            // 形参——槽位绑定对其无意义，必须保留旧的全实参偏移口径。
            $paramNames = is_array($meta['params'] ?? null) ? $meta['params'] : null;
            $fixedSlot = $magicCall || $isDispatch || $isReflectionInvoke;
            $bindings = $fixedSlot ? [] : $this->bindArgsToParams($effectiveArgs, $paramNames);
            // T-05 参数档位返回摘要：被调方有摘要且本站点带污点实参时，以
            // 「实参档 ∩ 幸存档」替换实参透传（净化包装判净）；形参缺行保守透传
            if ($argUnion !== []) {
                $rows = $this->paramReturnsOf($callee);
                if ($rows !== null) {
                    $surviving = [];
                    if ($fixedSlot) {
                        foreach ($argResults as $index => $res) {
                            if ($res['kinds'] === []) {
                                continue;
                            }
                            $surviveIndex = $magicCall ? 1 : $index - 1;
                            if ($surviveIndex < 0) {
                                continue;
                            }
                            $row = $rows[$surviveIndex] ?? null;
                            $surviving = array_merge($surviving, $row === null
                                ? $res['kinds']
                                : array_intersect($res['kinds'], $row));
                        }
                    } else {
                        foreach ($bindings as $binding) {
                            $res = $argResults[$binding['argIndex']] ?? null;
                            if ($res === null || $res['kinds'] === []) {
                                continue;
                            }
                            $row = $rows[$binding['slot']] ?? null;
                            $surviving = array_merge($surviving, $row === null
                                ? $res['kinds']
                                : array_intersect($res['kinds'], $row));
                        }
                    }
                    $unionKinds = array_merge(array_diff($unionKinds, $argUnion), $surviving);
                }
            }
            // 返回值污点传播：被调方 return 档位（fixpoint 产物）并入调用结果
            if (isset($this->returnsTaint[$callee])) {
                $unionKinds = array_merge($unionKinds, $this->returnsTaint[$callee]);
            }
            $taintedArgs = [];
            if ($fixedSlot) {
                foreach ($argResults as $index => $res) {
                    if ($res['kinds'] === []) {
                        continue;
                    }
                    $paramIndex = $magicCall ? 1 : $index - 1;
                    if ($paramIndex < 0) {
                        continue;
                    }
                    $argExpr = $effectiveArgs[$index]['arg']->value;
                    $argKey = $this->varKeyOf($argExpr);
                    $taintedArgs[] = [
                        'index' => $paramIndex,
                        'kinds' => $res['kinds'],
                        'sanitizers' => $res['sanitizers'] ?? [],
                        'trace' => $argKey !== null ? ($state['tainted'][$argKey]['trace'] ?? []) : [],
                    ];
                }
            } else {
                foreach ($bindings as $binding) {
                    $res = $argResults[$binding['argIndex']] ?? null;
                    if ($res === null || $res['kinds'] === []) {
                        continue;
                    }
                    $argExpr = $effectiveArgs[$binding['argIndex']]['arg']->value;
                    $argKey = $this->varKeyOf($argExpr);
                    $taintedArgs[] = [
                        'index' => $binding['slot'],
                        'kinds' => $res['kinds'],
                        'sanitizers' => $res['sanitizers'] ?? [],
                        'trace' => $argKey !== null ? ($state['tainted'][$argKey]['trace'] ?? []) : [],
                    ];
                }
            }
            if ($taintedArgs !== []) {
                $state['callSites'][] = [
                    'callee' => $callee,
                    'args' => $taintedArgs,
                    'trace' => [],
                    'file' => $state['file'],
                    'line' => $node->getStartLine(),
                    'expr' => $this->snippet($node),
                    'callerLogicalId' => $state['logicalId'],
                ];
            }
        }

        // T-02 高阶函数表：array_map 等——数据实参污点绑定回调首形参。
        // 回调是闭包字面量 → 内联绑定（不进队列）；回调是 'func' 字符串字面量 →
        // 按用户函数目标登记 Phase B 绑定调用点；不可解析维持现状（盲区不产出）
        $hof = TaintRules::HOF_CALLBACKS[$short] ?? null;
        // M1.2f 净化回调 HOF：array_map('escapeshellarg', $args) / array_map('intval', ...)——
        // 回调是 Sanitizer 函数名（字符串字面量）时，对该 HOF 数据实参应用同款档位清除
        // （buildadmin Terminal::getCommand 的 escapeshellarg 归一，15381/15399 语义归位样本）
        if ($hof !== null && isset($nodeArgs[$hof[0]], $nodeArgs[$hof[1]])) {
            $callbackArg = $nodeArgs[$hof[0]]->value;
            $callbackName = $callbackArg instanceof Node\Scalar\String_ ? $callbackArg->value : '';
            $callbackContext = $callbackName !== '' ? TaintRules::sanitizerContext($callbackName) : null;
            if ($callbackContext !== null) {
                $cleared = match ($callbackContext) {
                    'numeric' => 'sql',
                    'filterNumeric' => 'sql',
                    'xss' => 'xss',
                    'cmd' => 'cmd',
                    'file' => 'file',
                    default => null,
                };
                if ($cleared !== null) {
                    $unionSanitized[] = $cleared;
                    $unionKinds = array_values(array_diff($unionKinds, [$cleared]));
                    $unionSanitizers[] = $callbackName;
                }
            }
        }
        if ($hof !== null
            && isset($nodeArgs[$hof[0]], $nodeArgs[$hof[1]])
            && ($argResults[$hof[1]]['kinds'] ?? []) !== []) {
            $this->bindHofCallback(
                $node,
                $nodeArgs[$hof[0]]->value,
                $argResults[$hof[1]],
                $nodeArgs[$hof[1]]->value,
                $state
            );
        }

        // M-R3：`$fn(...)` 非字面量 / 不可解析 → 污点实参时产出 CANDIDATE（替换整段跳过）；
        // T-02：closureOf 命中时上方已解析为 pseudo-callee（$callees 非空），此处不再降级；
        // T-03：dynamicDispatch 元数据供分诊过滤（callable-var 形态）
        if ($node instanceof Node\Expr\FuncCall
            && $target === ''
            && $callees === []
            && $node->name instanceof Node\Expr\Variable
            && $unionKinds !== []) {
            $argExpr = isset($nodeArgs[0]) ? $nodeArgs[0]->value : $node;
            $origin = $this->exprOriginTrace($argExpr, $state);
            $fnFinding = $this->finding(
                $this->rule('php-code-execution', 'CODE_EXECUTION', 'critical'),
                'CANDIDATE',
                ConfidenceScale::CANDIDATE,
                $state,
                $node->getStartLine(),
                $argExpr,
                $origin,
                $unionSanitizers
            );
            $fnFinding['dynamicDispatch'] = 'callable-var';
            $state['findings'][] = $fnFinding;
        }

        // T-03 Reflection 动态目标：new ReflectionFunction($_GET[...]) 的 invoke ——
        // 目标名受用户输入控制（攻击者选函数），无论实参是否污点均列 CANDIDATE
        if ($isReflectionInvoke
            && $callees === []
            && $node->var instanceof Node\Expr) {
            $rKey = $this->varKeyOf($node->var);
            if ($rKey !== null && ($state['reflectionTargets'][$rKey] ?? null) === 'dynamic') {
                $argExpr = isset($nodeArgs[0]) ? $nodeArgs[0]->value : $node;
                $origin = $this->exprOriginTrace($argExpr, $state);
                $refFinding = $this->finding(
                    $this->rule('php-code-execution', 'CODE_EXECUTION', 'critical'),
                    'CANDIDATE',
                    ConfidenceScale::CANDIDATE,
                    $state,
                    $node->getStartLine(),
                    $argExpr,
                    $origin,
                    $unionSanitizers
                );
                $refFinding['dynamicDispatch'] = 'reflection-dynamic';
                $state['findings'][] = $refFinding;
            }
        }

        return [
            'kinds' => array_values(array_unique($unionKinds)),
            'sanitized' => array_values(array_unique($unionSanitized)),
            'sanitizers' => array_values(array_unique($unionSanitizers)),
        ];
    }

    /**
     * M-defect1 实参 → 形参槽位绑定（命名/展开实参语义）。
     * - 位置实参：按位置序绑定（PHP 8 位置实参不可后置于命名实参——位置序即出现序；
     *   已被命名实参占用的槽位按 PHP 绑定语义跳过）；
     * - 命名实参：按形参名精确映射（foo(second: $t, first: $c) → second 落槽 1）；
     *   形参名未知或未命中不绑定（不猜测，避免错绑漏/误报）；
     * - 不可确定的展开实参（...$args 非字面量数组）：may 保守绑定到「当前位置序起、
     *   尚未占用」的全部槽位（一个实参对多个槽）——高估不漏；对 verdict 的影响：
     *   被调方可能多登记污点形参（候选面扩大），不会产生假 PROVEN（登记的实参污点
     *   本身为真）。
     * 槽位超出形参数量不绑定（沿用旧口径：无 variadic 打包信息，超位实参丢弃）。
     *
     * @param list<array{arg: Node\Arg, unknownUnpack: bool}> $effectiveArgs 展开后实参
     * @param list<?string>|null $paramNames 被调方形参名（小写化比对；null = 签名未知）
     * @return list<array{argIndex: int, slot: int}> 实参下标 => 形参槽位对
     */
    private function bindArgsToParams(array $effectiveArgs, ?array $paramNames): array
    {
        if ($paramNames === null || $paramNames === []) {
            return [];
        }
        $count = count($paramNames);
        $pairs = [];
        $positional = 0;
        $used = [];
        $pendingUnknown = [];
        foreach ($effectiveArgs as $i => $entry) {
            if ($entry['unknownUnpack']) {
                $pendingUnknown[] = $i;
                continue;
            }
            $arg = $entry['arg'];
            if ($arg->name instanceof Node\Identifier && (string) $arg->name->toString() !== '') {
                $nameLower = strtolower($arg->name->toString());
                foreach ($paramNames as $slot => $param) {
                    if ($param !== null && strtolower($param) === $nameLower) {
                        $pairs[] = ['argIndex' => $i, 'slot' => $slot];
                        $used[$slot] = true;
                        break;
                    }
                }
                continue;
            }
            while (isset($used[$positional])) {
                $positional++;
            }
            if ($positional >= $count) {
                continue;
            }
            $pairs[] = ['argIndex' => $i, 'slot' => $positional];
            $used[$positional] = true;
            $positional++;
        }
        foreach ($pendingUnknown as $i) {
            for ($slot = $positional; $slot < $count; $slot++) {
                if (!isset($used[$slot])) {
                    $pairs[] = ['argIndex' => $i, 'slot' => $slot];
                }
            }
        }
        return $pairs;
    }

    /** 赋值目标接收污点；数组字面量整组赋值按下标分槽（下标敏感），动态/缺键回退整组。 */
    private function assignTo(Node\Expr $var, Node\Expr $rhs, array $result, array &$state, int $line): void
    {
        $originTrace = $this->exprOriginTrace($rhs, $state);
        // 返回值污点来源：RHS 是用户调用时记录被调方（return 链 fixpoint 材料），
        // 并在 trace 步上带被调 logicalId（AI 审计帧锚点）
        $rhsCallee = $rhs instanceof Node\Expr\CallLike ? $this->calleeOf($rhs, $state) : null;
        $step = [
            'kind' => $this->isSourceExpr($rhs, $state) ? 'source' : 'propagation',
            'file' => $state['file'],
            'line' => $line,
            'expr' => $this->snippet($rhs),
        ];
        if ($rhsCallee !== null) {
            $step['logicalId'] = $rhsCallee;
        }

        if ($rhs instanceof Node\Expr\Array_) {
            $baseKey = $this->varKeyOf($var);
            if ($baseKey !== null) {
                $this->clearTaintTree($baseKey, $state);
                // T-03 callable 数组对：$pair = ['Q','run'] / [$this,'m'] 供
                // call_user_func_array($pair, ...) 目标合成
                $pair = $this->callablePairOf($rhs, $state);
                if ($pair !== null) {
                    $state['arrayLiterals'][$baseKey] = $pair;
                } else {
                    unset($state['arrayLiterals'][$baseKey]);
                }
                $dynamicKinds = [];
                foreach ($rhs->items as $item) {
                    if ($item === null) {
                        continue;
                    }
                    $itemResult = $this->evalExpr($item->value, $state);
                    $slot = $item->key !== null ? $this->dimLiteral($item->key) : null;
                    // M-defect5 数组字面量内嵌闭包：槽位键绑定 closureOf——
                    // $cfg = ['run' => function($x){...}] 后 $cfg['run']($tainted) 经
                    // FuncCall 名 ArrayDimFetch → closureOf 槽位键解析出 pseudo-callee。
                    // closureDefs 已在上方 evalExpr(Array_) 遍历元素时由 runClosure 注册。
                    if ($slot !== null
                        && ($item->value instanceof Node\Expr\Closure
                            || $item->value instanceof Node\Expr\ArrowFunction)) {
                        $state['closureOf'][$baseKey . '[' . $slot . ']']
                            = $this->closureIdOf($item->value, $state);
                    }
                    if ($slot !== null && $itemResult['kinds'] !== []) {
                        $this->setTaint($baseKey . '[' . $slot . ']', $itemResult['kinds'],
                            array_merge($originTrace, [$step]), $state);
                    } elseif ($itemResult['kinds'] !== []) {
                        // 动态键/无键（[] 追加）：值可能落入任意槽 → 整组污染（保守）
                        $dynamicKinds = array_merge($dynamicKinds, $itemResult['kinds']);
                    }
                }
                if ($dynamicKinds !== []) {
                    $this->setTaint($baseKey, $dynamicKinds,
                        array_merge($originTrace, [$step]), $state);
                }
                return;
            }
        }

        // Q2 静态属性写：self::$x = tainted / ClassName::$x = tainted → 引擎级槽
        if ($var instanceof Node\Expr\StaticPropertyFetch) {
            $key = $this->staticPropKey($var, $state);
            if ($key !== null) {
                if ($result['kinds'] !== []) {
                    $this->staticPropTaint[$key] = [
                        'kinds' => $result['kinds'],
                        'trace' => array_merge($originTrace, [$step]),
                    ];
                } else {
                    unset($this->staticPropTaint[$key]); // 清洁赋值清槽（may 语义下保守清）
                }
            }
            return;
        }
        // M-defect2 $GLOBALS['g'] = tainted：字面键写穿透引擎级全局存储（他函数
        // `global $g` / `$GLOBALS['g']` 回读可见）；动态键写整表 may 污染（$globals[*]）
        if ($var instanceof Node\Expr\ArrayDimFetch
            && $var->var instanceof Node\Expr\Variable
            && is_string($var->var->name)
            && strtolower($var->var->name) === 'globals') {
            $globalsDim = $var->dim !== null ? $this->dimLiteral($var->dim) : null;
            if ($globalsDim !== null) {
                $storeKey = '$' . strtolower($globalsDim);
                if ($result['kinds'] !== []) {
                    $this->globalTaint[$storeKey] = [
                        'kinds' => $result['kinds'],
                        'trace' => array_merge($originTrace, [$step]),
                    ];
                } else {
                    unset($this->globalTaint[$storeKey]);
                }
            } elseif ($result['kinds'] !== []) {
                $this->globalTaint['$globals[*]'] = [
                    'kinds' => $result['kinds'],
                    'trace' => array_merge($originTrace, [$step]),
                ];
            }
            // 不 return：继续通用槽位记录（本作用域 $GLOBALS['g'] 槽位读保持原语义）
        }
        $targets = [];
        if ($var instanceof Node\Expr\List_ || $var instanceof Node\Expr\Array_) {
            foreach ($var->items as $item) {
                if ($item !== null) {
                    $key = $this->varKeyOf($item->value);
                    if ($key !== null) {
                        $targets[] = $key;
                    }
                }
            }
        } else {
            $key = $this->varKeyOf($var);
            if ($key !== null) {
                $targets[] = $key;
            }
        }
        // M-P1 类型/字面量追踪 + T-02 闭包绑定：$v = new X（类型）、$v = 'lit'（动态名）、
        // $v = function...{}（闭包）、$this->prop = new X（类属性表）
        $isClosureRhs = $rhs instanceof Node\Expr\Closure || $rhs instanceof Node\Expr\ArrowFunction;
        if ($isClosureRhs) {
            // T-02 闭包注册：任意可 varKey 目标（$f / $this->cb / $arr['k']）绑定 closureOf；
            // $this->prop 另记引擎级类属性闭包表（跨方法构造器存、他法调）
            $closureKey = $this->varKeyOf($var);
            if ($closureKey !== null) {
                $state['closureOf'][$closureKey] = $this->closureIdOf($rhs, $state);
            }
            if ($var instanceof Node\Expr\PropertyFetch
                && $var->var instanceof Node\Expr\Variable
                && strtolower((string) $var->var->name) === 'this'
                && $var->name instanceof Node\Identifier
                && ($state['class'] ?? null) !== null) {
                $this->classPropClosures[
                    strtolower((string) $state['class']) . '\\' . strtolower($var->name->toString())
                ] = $this->closureIdOf($rhs, $state);
            }
        }
        if ($var instanceof Node\Expr\Variable && is_string($var->name)) {
            $key = '$' . strtolower($var->name);
            if ($rhs instanceof Node\Expr\New_ && $rhs->class instanceof Node\Name
                && !$rhs->class->isSpecialClassName()) {
                $state['varTypes'][$key] = $rhs->class->toString();
                unset($state['stringLiterals'][$key], $state['closureOf'][$key]);
                // T-03 Reflection 目标登记：new ReflectionFunction/ReflectionMethod
                //（'ok:<logicalId>' 字面量可解析 / 'dynamic' 名称受污点控制 / null 不可知）
                $state['reflectionTargets'][$key] = $this->reflectionTargetOf($rhs, $state);
            } elseif ($rhs instanceof Node\Scalar\String_) {
                $state['stringLiterals'][$key] = $rhs->value;
                unset($state['closureOf'][$key], $state['varTypes'][$key], $state['reflectionTargets'][$key]);
            } elseif (($containerClass = $this->containerMakeClass($rhs)) !== null) {
                // Q2 服务容器构造点：app(X::class)/App::make(X::class)/Container::get(X::class)
                $state['varTypes'][$key] = $containerClass;
                unset($state['stringLiterals'][$key], $state['closureOf'][$key], $state['reflectionTargets'][$key]);
            } elseif (!$isClosureRhs) {
                // T-02/T-03 竞争清理：重赋值为普通表达式时解绑闭包/字面量/反射追踪
                unset($state['closureOf'][$key], $state['reflectionTargets'][$key], $state['arrayLiterals'][$key]);
            }
        } elseif ($var instanceof Node\Expr\PropertyFetch
            && $var->var instanceof Node\Expr\Variable
            && strtolower((string) $var->var->name) === 'this'
            && $var->name instanceof Node\Identifier
            && ($state['class'] ?? null) !== null) {
            $type = null;
            if ($rhs instanceof Node\Expr\New_ && $rhs->class instanceof Node\Name
                && !$rhs->class->isSpecialClassName()) {
                $type = $rhs->class->toString();
            } elseif ($rhs instanceof Node\Expr\Variable && is_string($rhs->name)) {
                // Laravel 构造注入主形态：$this->gw = $gw（形参类型声明）
                $type = $state['varTypes']['$' . strtolower($rhs->name)] ?? null;
            }
            if ($type !== null) {
                $this->classPropTypes[strtolower((string) $state['class']) . '\\' . strtolower($var->name->toString())]
                    = $type;
            }
        }
        foreach ($targets as $key) {
            if ($rhsCallee !== null) {
                $state['varCallSources'][$key][] = $rhsCallee;
            }
            // M-defect2：写穿透全局存储——(a) `global $g` 声明下的赋值（global 引用
            // 语义）；(b) 文件顶层作用域（file-scope 伪 callable 即全局作用域，裸赋值
            // 本就是全局写入）。清洁赋值同步清存储，读者重分析收敛。
            if ($var instanceof Node\Expr\Variable
                && (isset($state['globalVars'][$key])
                    || str_ends_with((string) ($state['logicalId'] ?? ''), '#file-scope'))) {
                if ($result['kinds'] !== []) {
                    $this->globalTaint[$key] = [
                        'kinds' => $result['kinds'],
                        'trace' => array_merge($originTrace, [$step]),
                    ];
                } else {
                    unset($this->globalTaint[$key]);
                }
            }
            $existing = $state['tainted'][$key] ?? null;
            $trace = array_merge($originTrace, [$step]);
            if ($existing !== null && (($state['condDepth'] ?? 0) > 0)) {
                // 条件分支内重赋值：may-合并而非覆盖——污点可能存活于未走分支（保守不漏报）
                $state['tainted'][$key] = [
                    'kinds' => array_values(array_unique(array_merge(
                        $existing['kinds'], $result['kinds']))),
                    'dynamic' => ($existing['dynamic'] ?? false) || !empty($result['dynamic']),
                    'trace' => $existing['trace'] !== [] ? $existing['trace'] : $trace,
                    'sanitized' => array_values(array_unique(array_merge(
                        (array) ($existing['sanitized'] ?? []), (array) $result['sanitized']))),
                    'sanitizers' => array_values(array_unique(array_merge(
                        (array) ($existing['sanitizers'] ?? []), (array) ($result['sanitizers'] ?? [])))),
                ];
            } elseif ($result['kinds'] !== []) {
                // sanitized 档随污点条目持久化：后续 Sink 命中时用于 SANITIZED 证据行判定；
                // sanitizers 名单同步持久化（§15.2 Sanitizer 判断展示）
                $state['tainted'][$key] = [
                    'kinds' => $result['kinds'],
                    'dynamic' => !empty($result['dynamic']),
                    'trace' => $trace,
                    'sanitized' => $result['sanitized'],
                    'sanitizers' => $result['sanitizers'] ?? [],
                ];
            } elseif ($result['sanitized'] !== []) {
                // M1.3：判净赋值保留 kinds=[] 证据条目（含 trace/sanitizers）——
                // Sink 命中处据此产出 SANITIZED 证据行，净化不再静默消失
                $state['tainted'][$key] = [
                    'kinds' => [],
                    'dynamic' => !empty($result['dynamic']),
                    'trace' => $trace,
                    'sanitized' => $result['sanitized'],
                    'sanitizers' => $result['sanitizers'] ?? [],
                ];
                $state['sanitized'][$key] = true;
            } else {
                unset($state['tainted'][$key]);
            }
            if ($this->exprCarriesHtml($rhs, $state) || $this->exprCarriesHtml($var, $state)) {
                $state['htmlTainted'][$key] = true;
            }
        }
    }

    /** @param list<string> $kinds */
    private function setTaint(string $key, array $kinds, array $trace, array &$state): void
    {
        $state['tainted'][$key] = ['kinds' => array_values(array_unique($kinds)), 'trace' => $trace];
    }

    /** 清除整组赋值目标的旧污染（基键 + 全部下标子键）。 */
    private function clearTaintTree(string $baseKey, array &$state): void
    {
        unset($state['tainted'][$baseKey]);
        $prefix = $baseKey . '[';
        foreach (array_keys($state['tainted']) as $k) {
            if (is_string($k) && str_starts_with($k, $prefix)) {
                unset($state['tainted'][$k]);
            }
        }
    }

    /**
     * 下标路径读取：精确槽位 ∪ 全部祖先前缀（含整组键）∪ 同层动态槽标记 base[*]；
     * 读取路径含 [*]（动态下标读）时按最长字面前缀扫描全部子键（保守并集）。
     *
     * @return list<string>
     */
    private function readPathTaint(string $key, array $state): array
    {
        $kinds = [];
        $prefix = $key;
        while (true) {
            if (isset($state['tainted'][$prefix])) {
                $kinds = array_merge($kinds, $state['tainted'][$prefix]['kinds']);
            }
            $pos = strrpos($prefix, '[');
            if ($pos === false) {
                break;
            }
            $prefix = substr($prefix, 0, $pos);
        }
        $baseEnd = strpos($key, '[');
        if ($baseEnd !== false) {
            $starKey = substr($key, 0, $baseEnd) . '[*]';
            if (isset($state['tainted'][$starKey])) {
                $kinds = array_merge($kinds, $state['tainted'][$starKey]['kinds']);
            }
        }
        if (str_contains($key, '[*]')) {
            $litPrefix = substr($key, 0, strpos($key, '[*]')) . '[';
            foreach ($state['tainted'] as $k => $meta) {
                if (is_string($k) && str_starts_with($k, $litPrefix)) {
                    $kinds = array_merge($kinds, $meta['kinds']);
                }
            }
        }
        return array_values(array_unique($kinds));
    }

    /**
     * @param list<string> $kinds
     * @param list<array<string, mixed>> $trace
     */
    private function taintFresh(string $key, array $kinds, array $trace, array &$state): void
    {
        $state['tainted'][$key] = ['kinds' => $kinds, 'trace' => $trace];
    }

    /**
     * T-05 参数档位返回摘要（惰性 + memo）：每个形参单独以全档污染分析被调方，
     * 取返回幸存档位。调用点以 实参档 ∩ 幸存档 替代无条件实参透传——
     * intval 包装（幸存=全档−sql）判净、return $x 透传（幸存=全档）保真；
     * 内部 Source 返回仍由 returnsTaint fixpoint 独立并入（两通道正交）。
     * 递归环（f→g→f）保守回退 null（维持透传）；无参 callable 不参与。
     *
     * @return list<list<string>>|null paramIndex => 幸存档位
     */
    private function paramReturnsOf(string $callee): ?array
    {
        if (array_key_exists($callee, $this->paramReturns)) {
            return $this->paramReturns[$callee];
        }
        $meta = $this->callables[$callee] ?? null;
        if ($meta === null || ($meta['params'] ?? []) === []) {
            $this->paramReturns[$callee] = null;
            return null;
        }
        if (isset($this->paramReturnsInProgress[$callee])) {
            return null; // 计算中环：保守回退透传（不缓存，后续可补全）
        }
        $this->paramReturnsInProgress[$callee] = true;
        $rows = [];
        foreach ($meta['params'] as $i => $paramName) {
            if (!is_string($paramName) || $paramName === '') {
                $rows[$i] = null;
                continue;
            }
            $result = $this->analyzeCallable($meta, [
                '$' . strtolower($paramName) => ['kinds' => self::KINDS, 'trace' => []],
            ]);
            $rows[$i] = array_values(array_unique($result['returnKinds']));
        }
        unset($this->paramReturnsInProgress[$callee]);
        $this->paramReturns[$callee] = $rows;
        return $rows;
    }

    // ---------------------------------------------------------------- Sink 检查

    private function checkCallSinks(Node\Expr\CallLike $node, string $target, array &$state): void
    {
        $rule = TaintRules::sinkFor($target);
        if ($rule === null) {
            return;
        }
        $sinkKind = $this->sinkKind((string) $rule['type']);
        $args = CallArgs::of($node);
        $line = $node->getStartLine();

        if (($rule['argFilter'] ?? null) === 'pregE') {
            $pattern = isset($args[0]) ? $args[0]->value : null;
            if (!$pattern instanceof Node\Scalar\String_ || !$this->hasEModifier($pattern->value)) {
                return; // 无 /e 修饰符不命中
            }
        }
        if (($rule['argFilter'] ?? null) === 'curloptUrl') {
            // 真实形态 curl_setopt($ch, CURLOPT_URL, $url)：选项在 args[1]（ConstFetch 常量），
            // URL 在 args[2]；兼容字符串字面量选项（CURLOPT_URL 拼写）与旧式两参误写不命中
            if (count($args) < 3) {
                return;
            }
            $opt = $args[1]->value;
            $isUrlOpt = ($opt instanceof Node\Expr\ConstFetch && strcasecmp($opt->name->getLast(), 'CURLOPT_URL') === 0)
                || ($opt instanceof Node\Scalar\String_ && stripos($opt->value, 'CURLOPT_URL') !== false);
            if ($isUrlOpt) {
                $urlResult = $this->evalExpr($args[2]->value, $state);
                $this->checkSinkKinds($rule, $sinkKind, $urlResult, $state, $line, $args[2]->value);
            }
            return;
        }
        if (($rule['argFilter'] ?? null) === 'httpClientUrl') {
            // M1.2e HTTP 客户端语义：request($method, $uri, $options)——URL 控制面只在
            // args[1]；options（query/headers/json）携带污点是请求数据而非 SSRF
            // （buildadmin logStart 的固定 base_uri + 字面路径 + 污点 query 误报样本 15372）
            $urlArgs = $this->sinkArgCandidates($args, 'httpClientUrl');
            if ($urlArgs === []) {
                return;
            }
            foreach ($urlArgs as $urlArg) {
                $urlResult = $this->evalExpr($urlArg->value, $state);
                $this->checkSinkKinds($rule, $sinkKind, $urlResult, $state, $line, $urlArg->value);
            }
            return;
        }
        if (($rule['argFilter'] ?? null) === 'fgcScheme') {
            // file_get_contents：实参/来源链含 URL scheme 字面量证据（http://、gopher://、php://filter 等）
            // 改判 php-ssrf，否则维持路径读取——区分「用户可控 URL」与「用户可控路径」两种攻击面
            $fileArgs = $this->sinkArgCandidates($args, 'fgcScheme');
            if ($fileArgs === []) {
                return;
            }
            foreach ($fileArgs as $fileArg) {
                $effRule = $this->hasUrlSchemeEvidence($fileArg->value, $state)
                    ? $this->rule('php-ssrf', 'SSRF', 'high')
                    : $rule;
                $result = $this->evalExpr($fileArg->value, $state);
                $this->checkSinkKinds($effRule, $this->sinkKind((string) $effRule['type']), $result, $state, $line, $fileArg->value);
            }
            return;
        }

        if (($rule['argFilter'] ?? null) === 'sqlFirstArg' || ($rule['argFilter'] ?? null) === 'sqlSecondArg') {
            // M1 参数绑定语义：只检查 SQL 文本实参位（think-orm Db::query($sql, $bind)、
            // PDO::query、Laravel selectRaw($sql, $bindings) 等主形态）；其余实参为绑定
            // 参数/驱动选项——绑定位带源时产出 SANITIZED 证据行（bind-param-position）。
            // M-defect1：命名实参形态（query: $sql）下 SQL 位不固定——按惯用形参名补候选
            $sqlArgs = $this->sinkArgCandidates($args, (string) $rule['argFilter']);
            $sqlHit = false;
            foreach ($sqlArgs as $sqlArg) {
                $sqlResult = $this->evalExpr($sqlArg->value, $state);
                if ($sqlResult['kinds'] !== []) {
                    $sqlHit = true;
                }
                $this->checkSinkKinds($rule, $sinkKind, $sqlResult, $state, $line, $sqlArg->value);
            }
            if ($sqlArgs === [] || $sqlHit) {
                return;
            }
            // SQL 位全净：绑定位带源产出 SANITIZED 证据行
            foreach ($args as $bindArg) {
                if (in_array($bindArg, $sqlArgs, true)) {
                    continue;
                }
                $bindResult = $this->evalExpr($bindArg->value, $state);
                if ($bindResult['kinds'] === []) {
                    continue;
                }
                $bindOrigin = $this->exprOriginTrace($bindArg->value, $state);
                if (!$this->hasSourceStep($bindOrigin)) {
                    continue;
                }
                $state['findings'][] = $this->finding($rule, 'SANITIZED', ConfidenceScale::NEGATIVE,
                    $state, $line, $bindArg->value, $bindOrigin, ['bind-param-position']);
                break;
            }
            return;
        }

        foreach ($args as $arg) {
            $result = $this->evalExpr($arg->value, $state);
            $this->checkSinkKinds($rule, $sinkKind, $result, $state, $line, $arg->value);
        }
    }

    /**
     * M-defect1 位置过滤 Sink 的候选实参位：位置实参（原口径）∪ 命名实参按惯用
     * 内置形参名补充（PHP 8 命名实参使 SQL/URL 位不再固定首位；只认显式命名，
     * 不猜其他名字——不引入误报面）。
     *
     * @param list<Node\Arg> $args
     * @return list<Node\Arg>
     */
    private function sinkArgCandidates(array $args, string $filter): array
    {
        $positional = match ($filter) {
            'sqlSecondArg' => count($args) > 1 ? 1 : 0,
            'httpClientUrl' => 1,
            default => 0, // sqlFirstArg / fgcScheme
        };
        $names = match ($filter) {
            'sqlFirstArg', 'sqlSecondArg' => ['query', 'sql', 'statement'],
            'httpClientUrl' => ['uri', 'url'],
            'fgcScheme' => ['filename', 'path'],
            default => [],
        };
        $candidates = isset($args[$positional]) ? [$args[$positional]] : [];
        foreach ($args as $arg) {
            if ($arg->name instanceof Node\Identifier
                && in_array(strtolower($arg->name->toString()), $names, true)
                && !in_array($arg, $candidates, true)) {
                $candidates[] = $arg;
            }
        }
        return $candidates;
    }

    /** preg_replace('/x/e', ...) 的 /e 修饰符识别（PHP<7 才执行）。 */
    private function hasEModifier(string $pattern): bool
    {
        if (strlen($pattern) < 3) {
            return false;
        }
        $delim = $pattern[0];
        if (!in_array($delim, ['/','#','~','!','%','+','('], true)) {
            return false;
        }
        return str_ends_with($pattern, 'e') && in_array($pattern[strlen($pattern) - 2], ['/','#','~','!','%','+',')'], true);
    }

    /**
     * URL scheme 字符串证据：实参表达式子树中的字符串字面量（直接形态
     * file_get_contents($_GET['u'] ?? 'http://x')）∪ 变量来源链 trace 文本
     * （中转形态 $url = $_GET['url'] ?? 'gopher://...' 后 @file_get_contents($url)）。
     */
    private function hasUrlSchemeEvidence(Node\Expr $arg, array $state): bool
    {
        $texts = [];
        $this->collectStringLiterals($arg, $texts);
        foreach ($this->exprOriginTrace($arg, $state) as $step) {
            if (isset($step['expr']) && is_string($step['expr'])) {
                $texts[] = $step['expr'];
            }
        }
        foreach ($texts as $text) {
            if (preg_match(
                '~(?:https?|ftps?|sftp|gopher|dict|phar|file|ldap|ssh2|zip|compress\.zlib|php)://~i',
                $text
            ) === 1) {
                return true;
            }
        }
        return false;
    }

    /** 递归收集表达式子树内的字符串字面量（含 coalesce 默认值、拼接常量段）。 @param list<string> $out */
    private function collectStringLiterals(Node $node, array &$out): void
    {
        if ($node instanceof Node\Scalar\String_) {
            $out[] = $node->value;
        }
        foreach ($node->getSubNodeNames() as $name) {
            $sub = $node->$name;
            if ($sub instanceof Node) {
                $this->collectStringLiterals($sub, $out);
            } elseif (is_array($sub)) {
                foreach ($sub as $item) {
                    if ($item instanceof Node) {
                        $this->collectStringLiterals($item, $out);
                    }
                }
            }
        }
    }

    /**
     * Sink 档位核对：活跃档命中 → PROVEN；档被 Sanitizer 清除且变量有 Source 起点 → SANITIZED 证据行。
     *
     * @param array<string, mixed> $rule
     * @param array{kinds: list<string>, sanitized: list<string>, sanitizers?: list<string>} $result
     */
    private function checkSinkKinds(array $rule, string $sinkKind, array $result, array &$state, int $line, Node\Expr $argExpr): void
    {
        $active = in_array($sinkKind, $result['kinds'], true)
            || ($sinkKind === 'generic' && $result['kinds'] !== []);
        // 拼接/插值表达式直传 Sink 时沿子表达式递归找回污点变量 trace（一期遗漏形态）
        $origin = $this->exprOriginTrace($argExpr, $state);
        $sanitizers = $result['sanitizers'] ?? [];

        if ($active) {
            // M1.2b realpath 包含约束：file 档 Sink 命中已受 realpath+前缀包含检查的变量 → SANITIZED 证据
            // （active 污点即充分——参数污点形态的 trace 仅含 propagation 步，不强制 source 步）
            if ($sinkKind === 'file' && $this->argUnderContainment($argExpr, $state)) {
                $state['findings'][] = $this->finding($rule, 'SANITIZED', ConfidenceScale::NEGATIVE, $state, $line,
                    $argExpr, $origin, array_merge($sanitizers, ['realpath-containment']));
                return;
            }
            if (!empty($result['dynamic'])) {
                // §6.5.1 可变变量（$$name）路径：污点可证但目标动态，降级 CANDIDATE 不入 PROVEN/HIGH；
                // T-03：dynamicDispatch 元数据供 Java/前端噪声分诊过滤
                $dynFinding = $this->finding($rule, 'CANDIDATE', ConfidenceScale::CANDIDATE, $state, $line, $argExpr, $origin, $sanitizers);
                $dynFinding['dynamicDispatch'] = 'variable-variable';
                $state['findings'][] = $dynFinding;
                return;
            }
            $state['findings'][] = $this->finding($rule, 'PROVEN', ConfidenceScale::PROVEN_TRACED, $state, $line, $argExpr, $origin, $sanitizers);
            return;
        }
        if (($rule['sinkHit'] ?? false) === true) {
            // §7.3：代码执行类「Sink 命中即报，污点命中升高置信度」——无值流证明列为候选；
            // CANDIDATE 为正向档（severity=medium），不违反 §10.1「无值流不报 HIGH/PROVEN」红线
            $state['findings'][] = $this->finding($rule, 'CANDIDATE', ConfidenceScale::CANDIDATE, $state, $line, $argExpr, $origin, $sanitizers);
            return;
        }
        if ($result['sanitized'] !== [] && in_array($sinkKind, $result['sanitized'], true)
            && $this->hasSourceStep($origin)) {
            $state['findings'][] = $this->finding($rule, 'SANITIZED', ConfidenceScale::NEGATIVE, $state, $line, $argExpr, $origin, $sanitizers);
        }
    }

    /** @param list<array<string, mixed>> $trace */
    private function hasSourceStep(array $trace): bool
    {
        foreach ($trace as $step) {
            if (($step['kind'] ?? '') === 'source' || ($step['kind'] ?? '') === 'param') {
                return true;
            }
        }
        return false;
    }

    /** @return list<array<string, mixed>> */
    private function originTraceOf(Node\Expr $expr, array $state): array
    {
        $key = $this->varKeyOf($expr);
        return $key !== null ? ($state['tainted'][$key]['trace'] ?? []) : [];
    }

    /** 递归提取表达式首个污点变量的来源链（拼接/插值取第一条）。 @return list<array<string, mixed>> */
    private function exprOriginTrace(Node\Expr $expr, array $state): array
    {
        $direct = $this->originTraceOf($expr, $state);
        if ($direct !== []) {
            return $direct;
        }
        if ($expr instanceof Node\Expr\BinaryOp) {
            return $this->exprOriginTrace($expr->left, $state) ?: $this->exprOriginTrace($expr->right, $state);
        }
        if ($expr instanceof Node\Expr\Encapsed) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\Expr) {
                    $found = $this->exprOriginTrace($part, $state);
                    if ($found !== []) {
                        return $found;
                    }
                }
            }
        }
        if ($expr instanceof Node\Expr\Array_) {
            // P2 值级证据：数组实参（Db::query($sql, [$table]) 主形态）逐项取来源链——
            // 值流档位（evalExpr）已有数组粗粒度聚合，此处补 trace 递归防 sink-only 断链
            foreach ($expr->items as $item) {
                if ($item !== null) {
                    $found = $this->exprOriginTrace($item->value, $state);
                    if ($found !== []) {
                        return $found;
                    }
                }
            }
        }
        if ($expr instanceof Node\Expr\ArrayDimFetch) {
            // $arr['k']：槽位键直查 + 整组聚合（与 evalExpr 数组粗粒度口径一致）
            $found = $this->originTraceOf($expr, $state);
            if ($found !== []) {
                return $found;
            }
            return $this->exprOriginTrace($expr->var, $state);
        }
        if ($expr instanceof Node\Expr\CallLike) {
            // 调用返回值污点（returnsTaint 通道）：实参链首条（返回值来源常为实参透传）
            foreach (CallArgs::of($expr) as $arg) {
                $found = $this->exprOriginTrace($arg->value, $state);
                if ($found !== []) {
                    return $found;
                }
            }
        }
        return [];
    }

    /**
     * @param array<string, mixed> $rule
     * @param list<array<string, mixed>> $originTrace
     * @param list<string> $sanitizers 链上 Sanitizer 函数名（SANITIZED=生效名单；PROVEN=已遇到但未覆盖该 Sink 档）
     * @return array<string, mixed>
     */
    private function finding(array $rule, string $verdict, float $confidence, array $state, int $line, Node\Expr $argExpr, array $originTrace, array $sanitizers = []): array
    {
        $trace = $originTrace;
        $trace[] = [
            'kind' => 'sink',
            'file' => $state['file'],
            'line' => $line,
            'expr' => $this->snippet($argExpr),
            'logicalId' => $state['logicalId'],
        ];
        $originHops = count($originTrace);
        $scored = $this->scoreWithHops($verdict, $confidence, $originHops, $originTrace);
        return [
            'ruleCode' => $rule['rule'],
            'type' => $rule['type'],
            'severity' => $verdict === 'PROVEN'
                ? $rule['severity']
                : ($verdict === 'CANDIDATE' ? 'medium' : 'low'),
            'verdict' => $verdict,
            'confidence' => $scored['confidence'],
            'scoreBreakdown' => $scored['breakdown'],
            'file' => $state['file'],
            'line' => $line,
            'logicalId' => $state['logicalId'],
            'methodName' => substr($state['logicalId'], (int) strrpos($state['logicalId'], '#') + 1),
            'message' => $verdict === 'PROVEN'
                ? '用户输入（Source）未经有效净化进入 ' . $rule['type'] . ' 危险操作（Sink），污点链完整可证。'
                : ($verdict === 'CANDIDATE'
                    ? '危险操作（Sink/模式）命中，未取得 Source→Sink 污点证明，列为候选发现（CANDIDATE），请人工复核。'
                    : 'Sink 命中但对应上下文污点已被有效 Sanitizer 清除，仅保留证据行。'),
            'fix' => self::FIX_ADVICE[$rule['rule']] ?? '参照规则修复建议处理。',
            'sanitizers' => array_values(array_unique($sanitizers)),
            'trace' => $trace,
        ];
    }

    /**
     * @param list<array<string, mixed>> $originTrace
     * @return array{confidence: float, breakdown: array<string, mixed>}
     */
    private function scoreWithHops(string $verdict, float $confidence, int $originHops, array $originTrace): array
    {
        $proven = $verdict === 'PROVEN';
        $sinkConfirmed = $proven;
        if ($originHops > 0) {
            $ratio = $proven ? 1.0 : ($verdict === 'CANDIDATE' ? $originHops / ($originHops + 1) : 0.0);
            if ($proven) {
                $confidence = ConfidenceScale::PROVEN_TRACED;
            }
            $kindAndBase = $this->taxonomyFromOrigin($originTrace);
            $breakdown = [
                'score' => $confidence,
                'basePercent' => $kindAndBase['base'],
                'propagationRatio' => $ratio,
                'gapCreditRatio' => 0.0,
                'sinkConfirmed' => $sinkConfirmed,
                'totalChains' => 1,
                'completedChains' => $proven ? 1 : 0,
                'sinkConfirmedChains' => $proven ? 1 : 0,
                'formula' => 'php-hops',
                'totalHops' => $originHops,
                'sourceKind' => $kindAndBase['kind'],
                'sourceCategory' => $kindAndBase['category'],
            ];
            return ['confidence' => $confidence, 'breakdown' => $breakdown];
        }
        $ratio = $proven ? 1.0 : 0.0;
        $breakdown = [
            'score' => $confidence,
            // TODO-203：无 origin 路径（模式/无源命中）档位完整化——UNKNOWN 20 契约刻度，
            // 与有 hops 路径字段对齐（confidence 公式不动：CANDIDATE 0.45 是跨引擎校准契约）
            'basePercent' => self::SOURCE_KIND_BASE_PERCENT['UNKNOWN'],
            'propagationRatio' => $ratio,
            'gapCreditRatio' => 0.0,
            'sinkConfirmed' => $sinkConfirmed,
            'totalChains' => 1,
            'completedChains' => $proven ? 1 : 0,
            'sinkConfirmedChains' => $proven ? 1 : 0,
            'formula' => 'staticVerdict+binaryRatio',
            'sourceKind' => 'UNKNOWN',
        ];
        return ['confidence' => $confidence, 'breakdown' => $breakdown];
    }

    /** TODO-203 契约第二批：basePercent 刻度（contracts/source-taxonomy-v1 唯一权威定义，
     * tests/SourceTaxonomyContractTest.php 断言一致——任一漂移即测试失败）。PHP 支持档位：
     * WEB_REQUEST / FILE_UPLOAD / DESERIALIZATION / UNKNOWN（workerSupport 矩阵）。
     */
    public const SOURCE_KIND_BASE_PERCENT = [
        'WEB_REQUEST' => 50,
        'FILE_UPLOAD' => 45,
        'DESERIALIZATION' => 35,
        'UNKNOWN' => 20,
    ];

    public static function basePercentFor(string $kind): int
    {
        return self::SOURCE_KIND_BASE_PERCENT[$kind] ?? 20;
    }

    /**
     * @param list<array<string, mixed>> $originTrace
     * @return array{kind: string, base: int, category: string|null}
     */
    private function taxonomyFromOrigin(array $originTrace): array
    {
        foreach ($originTrace as $step) {
            $expr = strtolower((string) ($step['expr'] ?? $step['kind'] ?? ''));
            if ($expr === '') {
                continue;
            }
            if (str_contains($expr, '_files') || str_contains($expr, 'uploadedfile')) {
                return ['kind' => 'FILE_UPLOAD', 'base' => self::SOURCE_KIND_BASE_PERCENT['FILE_UPLOAD'], 'category' => 'FILE_UPLOAD'];
            }
            // TODO-138：Header 是一等 Web 输入源——getallheaders()/$_SERVER['HTTP_*']/
            // Symfony ->headers bag/CI3 user_agent 此前不命中任何关键词，落 UNKNOWN（base 20），
            // 漏掉攻击者可控的 header 载荷面
            if (str_contains($expr, 'getallheaders') || str_contains($expr, 'apache_request_headers')
                || str_contains($expr, '->headers') || str_contains($expr, 'user_agent')
                || ((str_contains($expr, '_server') || str_contains($expr, '->server')) && str_contains($expr, 'http_'))) {
                return ['kind' => 'WEB_REQUEST', 'base' => self::SOURCE_KIND_BASE_PERCENT['WEB_REQUEST'], 'category' => 'HTTP_HEADER'];
            }
            if (str_contains($expr, '_cookie') || str_contains($expr, '->cookies')) {
                return ['kind' => 'WEB_REQUEST', 'base' => self::SOURCE_KIND_BASE_PERCENT['WEB_REQUEST'], 'category' => 'COOKIE'];
            }
            // ThinkPHP param()/getpost() 为 GET/POST 混合读取，先于 ->request 接收者模式判参数档
            if (str_contains($expr, '->param(') || str_contains($expr, '->getpost')) {
                return ['kind' => 'WEB_REQUEST', 'base' => self::SOURCE_KIND_BASE_PERCENT['WEB_REQUEST'], 'category' => 'HTTP_PARAMETER'];
            }
            if (str_contains($expr, '_post') || str_contains($expr, 'php://input')
                || str_contains($expr, '->request') || str_contains($expr, '->post(')) {
                return ['kind' => 'WEB_REQUEST', 'base' => self::SOURCE_KIND_BASE_PERCENT['WEB_REQUEST'], 'category' => 'HTTP_BODY'];
            }
            // $_SERVER 非 HTTP_* 项（REQUEST_URI/PATH_INFO 等）仍为攻击者可影响面：kind 保持
            // WEB_REQUEST（召回优先），细档标 SERVER_META；HTTP_* 前缀精确化留 P1
            if (str_contains($expr, '_server') || str_contains($expr, '->server')) {
                return ['kind' => 'WEB_REQUEST', 'base' => self::SOURCE_KIND_BASE_PERCENT['WEB_REQUEST'], 'category' => 'SERVER_META'];
            }
            // M-defect2：$_ENV 环境变量读取按 SERVER_META 档（运行环境元数据面，
            // 非 WEB 请求参数面）——与 $_SERVER 非 HTTP 项同口径
            if (str_contains($expr, '_env')) {
                return ['kind' => 'WEB_REQUEST', 'base' => self::SOURCE_KIND_BASE_PERCENT['WEB_REQUEST'], 'category' => 'SERVER_META'];
            }
            if (str_contains($expr, '_get') || str_contains($expr, '_request')
                || str_contains($expr, '->query(') || str_contains($expr, '->input(')
                || str_contains($expr, 'request::')
                || str_contains($expr, '->all(')
                || str_contains($expr, '->only(') || str_contains($expr, '->except(')) {
                return ['kind' => 'WEB_REQUEST', 'base' => self::SOURCE_KIND_BASE_PERCENT['WEB_REQUEST'], 'category' => 'HTTP_PARAMETER'];
            }
            if (str_contains($expr, 'unserialize') || str_contains($expr, 'json_decode')) {
                return ['kind' => 'DESERIALIZATION', 'base' => self::SOURCE_KIND_BASE_PERCENT['DESERIALIZATION'], 'category' => 'DESERIALIZATION'];
            }
        }
        return ['kind' => 'UNKNOWN', 'base' => self::SOURCE_KIND_BASE_PERCENT['UNKNOWN'], 'category' => null];
    }

    // ---------------------------------------------------------------- Source / 解析辅助

    /** 表达式是否直接为 Source（用于 trace 的 source 步；含被 sanitizer 包裹的形态——起点仍是用户输入）。 */
    private function isSourceExpr(Node\Expr $expr, array $state): bool
    {
        if ($expr instanceof Node\Expr\Variable && is_string($expr->name)
            && in_array(strtolower($expr->name), TaintRules::SUPER_GLOBALS, true)) {
            return true;
        }
        if ($expr instanceof Node\Expr\BinaryOp) {
            // Coalesce（$_GET['x'] ?? '默认值'）与拼接（'前缀' . $_GET['x']）：
            // 数据起点仍是 Source（含 SANITIZED 证据行的 hasSourceStep 判定）
            return $this->isSourceExpr($expr->left, $state) || $this->isSourceExpr($expr->right, $state);
        }
        if ($expr instanceof Node\Expr\ArrayDimFetch && $expr->var instanceof Node\Expr\Variable) {
            return $this->isSourceExpr($expr->var, $state);
        }
        if ($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall) {
            $method = $expr->name instanceof Node\Identifier ? $expr->name->toString() : '';
            if ($expr->name instanceof Node\Expr\Variable && is_string($expr->name->name)) {
                $lit = $state['stringLiterals']['$' . strtolower($expr->name->name)] ?? null;
                if (is_string($lit) && $lit !== '') {
                    $method = $lit;
                }
            }
            return $method !== '' && $this->isRequestSource($expr->var, $method);
        }
        if ($expr instanceof Node\Expr\FuncCall) {
            $name = $this->callName($expr, $state);
            if ($name === null) {
                return false;
            }
            if (in_array(strtolower($name), TaintRules::SOURCE_FUNCTIONS, true)) {
                return true;
            }
            // intval($_GET['x']) 等整饰包裹：数据起点仍是 Source（SANITIZED 证据行语义）
            $short = strtolower(str_contains($name, '\\') ? substr($name, strrpos($name, '\\') + 1) : $name);
            if (TaintRules::sanitizerContext($short) !== null) {
                foreach (CallArgs::of($expr) as $arg) {
                    if ($this->isSourceExpr($arg->value, $state)) {
                        return true;
                    }
                }
            }
            return false;
        }
        if ($expr instanceof Node\Expr\Cast\Int_ || $expr instanceof Node\Expr\Cast\Double) {
            return $this->isSourceExpr($expr->expr, $state);
        }
        return false;
    }

    /** Laravel/ThinkPHP 输入 API：$request->input()、$this->request->param()、request()->get()。 */
    private function isRequestSource(Node\Expr $receiver, string $method): bool
    {
        $methodLower = strtolower($method);
        $receiverText = strtolower($this->print($receiver));
        foreach (TaintRules::REQUEST_VAR_METHODS as $var => $methods) {
            if (!in_array($methodLower, $methods, true)) {
                continue;
            }
            if (str_ends_with($receiverText, '$' . $var)
                || str_ends_with($receiverText, '->' . $var)
                || str_ends_with($receiverText, $var . '()')) {
                return true;
            }
        }
        // Symfony request bag：$request->query->get('q') / $this->request->attributes->get(…)（§6.5）
        if (in_array($methodLower, TaintRules::REQUEST_BAG_METHODS, true)) {
            foreach (TaintRules::REQUEST_BAG_SUFFIXES as $suffix) {
                if (str_ends_with($receiverText, $suffix)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * 调用目标解析（M-P1 多目标）：返回 logicalId 列表。
     * 实例调用：$this（类内）→ 接收者类型推断（形参类型/$v=new/$this->prop 构造注入）→
     * 接口/抽象多态实现并集；动态方法名按字面量或接收类型全 public 候选；__call 魔术兜底。
     * @return list<string>
     */
    private function resolveCallees(Node\Expr\CallLike $node, string $target, array $state): array
    {
        if ($node instanceof Node\Expr\FuncCall) {
            if ($target === '') {
                $varKey = null;
                if ($node->name instanceof Node\Expr\Variable && is_string($node->name->name)) {
                    $varKey = '$' . strtolower($node->name->name);
                } elseif ($node->name instanceof Node\Expr\PropertyFetch
                    || $node->name instanceof Node\Expr\NullsafePropertyFetch) {
                    // T-02：$this->cb($x) 形态（FuncCall 名为属性读取）
                    $varKey = $this->varKeyOf($node->name);
                } elseif ($node->name instanceof Node\Expr\ArrayDimFetch) {
                    // T-02：$handlers['run']($x) 形态（FuncCall 名为数组下标读取）
                    $varKey = $this->varKeyOf($node->name);
                }
                if ($varKey !== null) {
                    $lit = $state['stringLiterals'][$varKey] ?? null;
                    if (is_string($lit) && $lit !== '') {
                        $id = $this->index->resolveFunctionTarget($lit);
                        if ($id !== null) {
                            return [$id];
                        }
                    }
                    // T-02 闭包绑定：$f(...)/$this->cb(...) 命中注册表 → 合成 pseudo-callee
                    $closureId = $state['closureOf'][$varKey] ?? null;
                    if ((!is_string($closureId) || $closureId === '')
                        && $node->name instanceof Node\Expr\PropertyFetch
                        && $node->name->var instanceof Node\Expr\Variable
                        && strtolower((string) $node->name->var->name) === 'this'
                        && $node->name->name instanceof Node\Identifier
                        && ($state['class'] ?? null) !== null) {
                        // 引擎级 $this->prop 闭包表回退（跨方法：构造器存、他法调）
                        $closureId = $this->classPropClosures[
                            strtolower((string) $state['class']) . '\\' . strtolower($node->name->name->toString())
                        ] ?? null;
                    }
                    if (is_string($closureId) && $closureId !== '' && $this->ensureClosureCallable($closureId)) {
                        return [$closureId];
                    }
                    // T-02 __invoke：$obj(...) 接收者类型已知 → 解析 __invoke 方法目标
                    if ($node->name instanceof Node\Expr\Variable) {
                        $receiverType = $this->typeOfReceiver($node->name, $state);
                        if ($receiverType !== null) {
                            $invoke = $this->index->resolveInstanceTargets($receiverType, '__invoke');
                            if ($invoke !== []) {
                                return $invoke;
                            }
                        }
                    }
                }
                return [];
            }
            $short = strtolower(str_contains($target, '\\') ? substr($target, strrpos($target, '\\') + 1) : $target);
            if ($short === 'call_user_func' || $short === 'call_user_func_array') {
                $dispatch = $this->resolveCallableDispatch($node, $state);
                if ($dispatch !== []) {
                    return $dispatch;
                }
                return [];
            }
            $id = $this->index->resolveFunctionTargetFor((string) ($state['file'] ?? ''), $target);
            if ($id === null) {
                $id = $this->index->resolveFunctionTarget($target);
            }
            return $id !== null ? [$id] : [];
        }
        if ($node instanceof Node\Expr\StaticCall) {
            $sep = strpos($target, '::');
            if ($sep === false) {
                return [];
            }
            $classText = substr($target, 0, $sep);
            $method = substr($target, $sep + 2);
            // M-defect3 static:: LSB：与图侧同口径 may 并集（定义类+子类覆写）。
            // target 串里 static 已被 staticClassName() 换成定义类，须按原节点语法判定。
            if ($node->class instanceof Node\Name
                && strtolower($node->class->toString()) === 'static') {
                return $this->index->resolveLateStaticBindingTargets($classText, $method);
            }
            $id = $this->index->resolveStaticTarget($classText, $method);
            if ($id !== null) {
                return [$id];
            }
            // M-defect4 __callStatic 兜底：未定义静态方法 → 最近祖先的 __callStatic
            return $this->index->magicCallStaticFallback($classText, $method);
        }
        if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            // T-03 Reflection invoke：字面量目标已登记 → 直接返回目标（数据实参从 index 1 起）
            if ($node->name instanceof Node\Identifier) {
                $nameLower = strtolower($node->name->toString());
                if ($nameLower === 'invoke' || $nameLower === 'invokeargs') {
                    $rKey = $this->varKeyOf($node->var);
                    $rt = $rKey !== null ? ($state['reflectionTargets'][$rKey] ?? null) : null;
                    if (is_string($rt) && str_starts_with($rt, 'ok:')) {
                        return [substr($rt, 3)];
                    }
                }
            }
            $method = $node->name instanceof Node\Identifier ? $node->name->toString() : '';
            if ($node->var instanceof Node\Expr\Variable && is_string($node->var->name)
                && strtolower($node->var->name) === 'this' && $state['class'] !== null) {
                $targets = $this->index->resolveInstanceTargets((string) $state['class'], $method);
                if ($targets !== []) {
                    return $targets;
                }
                // T-02 属性闭包回退：$this->cb($x) 与方法调用同形，类内未定义该方法时
                // 查属性闭包（引擎级表 → state 槽位键）。__call 已在上行命中时优先。
                return $this->closureTargetsFor((string) $state['class'], $method,
                    strtolower($this->print($node->var) . '->' . $method), $state);
            }
            $receiverType = $this->typeOfReceiver($node->var, $state);
            if ($receiverType === null) {
                return [];
            }
            if ($node->name instanceof Node\Expr\Variable && is_string($node->name->name)) {
                // 动态方法名：字面量已知精确解析，未知取接收类型 public 候选（扇出上限）
                $literal = $state['stringLiterals']['$' . strtolower($node->name->name)] ?? null;
                if ($literal !== null) {
                    return $this->index->resolveInstanceTargets($receiverType, $literal);
                }
                return $this->index->publicMethodTargets($receiverType);
            }
            if ($method === '') {
                return [];
            }
            $targets = $this->index->resolveInstanceTargets($receiverType, $method);
            if ($targets !== []) {
                return $targets;
            }
            // T-02 属性闭包回退（接收者类型已知）：$obj->cb($x) 未命中方法 → 属性闭包
            return $this->closureTargetsFor(
                $receiverType,
                $method,
                strtolower($this->print($node->var) . '->' . $method),
                $state
            );
        }
        return [];
    }

    /**
     * T-02 属性闭包目标合成：$this->cb($x) / $obj->cb($x) 未命中类方法时，
     * 依引擎级类属性闭包表（构造注入形态）或 state 槽位键取 pseudo-callee。
     *
     * @return list<string>
     */
    private function closureTargetsFor(string $classFqcn, string $propName, string $stateKey, array $state): array
    {
        $propLower = strtolower($propName);
        $closureId = $this->classPropClosures[strtolower(ltrim($classFqcn, '\\')) . '\\' . $propLower] ?? null;
        if ((!is_string($closureId) || $closureId === '') && $stateKey !== '') {
            $closureId = $state['closureOf'][$stateKey] ?? null;
        }
        if (is_string($closureId) && $closureId !== '' && $this->ensureClosureCallable($closureId)) {
            return [$closureId];
        }
        return [];
    }

    /** FuncCall 短名（小写，去命名空间）。 */
    private function callShortName(Node\Expr\FuncCall $node, array $state = []): string
    {
        $name = $this->callName($node, $state);
        if ($name === null) {
            return '';
        }
        $lower = strtolower($name);
        return str_contains($lower, '\\') ? substr($lower, strrpos($lower, '\\') + 1) : $lower;
    }

    /**
     * __call/__callStatic 魔术兜底目标（logicalId 尾段 #Class::__call / #__call /
     * #Class::__callStatic / #__callStatic，大小写不敏感——logicalId 保留源码大小写）。
     * M-defect4：静态未命中兜底到 __callStatic 后数据实参同落第二形参（$name, $args）
     * ——静态调用 C::m($x) 的 $x 进 $args 数组。
     */
    private function isMagicCallCallee(string $logicalId): bool
    {
        $tail = strtolower(substr($logicalId, (int) strrpos($logicalId, '#') + 1));
        return $tail === '__call' || $tail === '__callstatic'
            || str_ends_with($tail, '::__call') || str_ends_with($tail, '::__callstatic');
    }

    /**
     * call_user_func(_array) 目标合成（M-P1 污点侧，与 extractor 图侧同口径）：
     * 'fn' / 'Cls::m' 字符串与 [$obj|'Cls'|Cls::class, 'm'] 数组形态。
     * T-03：spec 为变量时按 stringLiterals（'Cls::m' 存变量）与 arrayLiterals
     * （['Q','run'] 数组对存变量）解析。
     * @return list<string>
     */
    private function resolveCallableDispatch(Node\Expr\FuncCall $node, array $state): array
    {
        $args = CallArgs::of($node);
        if (!isset($args[0])) {
            return [];
        }
        $spec = $args[0]->value;
        if ($spec instanceof Node\Scalar\String_) {
            return $this->callableStringTargets($spec->value);
        }
        if ($spec instanceof Node\Expr\Variable && is_string($spec->name)) {
            $varKey = '$' . strtolower($spec->name);
            $pair = $state['arrayLiterals'][$varKey] ?? null;
            if (is_array($pair) && is_string($pair['class'] ?? null) && is_string($pair['method'] ?? null)) {
                $id = $this->index->resolveStaticTarget($pair['class'], $pair['method']);
                if ($id !== null) {
                    return [$id];
                }
                return $this->index->resolveInstanceTargets($pair['class'], $pair['method']);
            }
            $lit = $state['stringLiterals'][$varKey] ?? null;
            if (is_string($lit) && $lit !== '') {
                return $this->callableStringTargets($lit);
            }
            return [];
        }
        if ($spec instanceof Node\Expr\Array_ && count($spec->items) >= 2
            && $spec->items[0] !== null && $spec->items[1] !== null) {
            $target0 = $spec->items[0]->value;
            $target1 = $spec->items[1]->value;
            if (!$target1 instanceof Node\Scalar\String_) {
                return [];
            }
            if ($target0 instanceof Node\Scalar\String_) {
                $id = $this->index->resolveStaticTarget($target0->value, $target1->value);
                return $id !== null ? [$id] : [];
            }
            if ($target0 instanceof Node\Expr\ClassConstFetch && $target0->class instanceof Node\Name) {
                $id = $this->index->resolveStaticTarget($target0->class->toString(), $target1->value);
                return $id !== null ? [$id] : [];
            }
            $receiverType = $this->typeOfReceiver($target0, $state);
            if ($receiverType !== null) {
                return $this->index->resolveInstanceTargets($receiverType, $target1->value);
            }
        }
        return [];
    }

    /** @return list<string> 'fn' / 'Cls::m' 字符串 spec 目标合成。 */
    private function callableStringTargets(string $spec): array
    {
        if (str_contains($spec, '::')) {
            [$class, $method] = explode('::', $spec, 2);
            $id = $this->index->resolveStaticTarget($class, $method);
            return $id !== null ? [$id] : [];
        }
        $id = $this->index->resolveFunctionTarget($spec);
        return $id !== null ? [$id] : [];
    }

    /**
     * T-03 callable 数组对识别：[接收者, '方法名']（与 dispatch 语义同序）——
     * 接收者为字符串类名/ClassConstFetch/$this/new X/类型推断变量，方法为字符串。
     * @return array{class: string, method: string}|null
     */
    private function callablePairOf(Node\Expr\Array_ $rhs, array $state): ?array
    {
        $items = array_values(array_filter($rhs->items, static fn($i) => $i !== null));
        if (count($items) !== 2) {
            return null;
        }
        $methodExpr = $items[1]->value;
        if (!$methodExpr instanceof Node\Scalar\String_) {
            return null;
        }
        $class = $this->receiverClassName($items[0]->value, $state);
        if ($class === null) {
            return null;
        }
        return ['class' => $class, 'method' => $methodExpr->value];
    }

    /** @return string|null 类名（字符串/ClassConstFetch/$this/new X/类型推断接收者）。 */
    private function receiverClassName(Node\Expr $expr, array $state): ?string
    {
        if ($expr instanceof Node\Scalar\String_) {
            return $expr->value;
        }
        if ($expr instanceof Node\Expr\ClassConstFetch && $expr->class instanceof Node\Name
            && !$expr->class->isSpecialClassName()) {
            return $expr->class->toString();
        }
        if ($expr instanceof Node\Expr\Variable && is_string($expr->name)
            && strtolower($expr->name) === 'this' && ($state['class'] ?? null) !== null) {
            return (string) $state['class'];
        }
        if ($expr instanceof Node\Expr\New_ && $expr->class instanceof Node\Name
            && !$expr->class->isSpecialClassName()) {
            return $expr->class->toString();
        }
        if ($expr instanceof Node\Expr\Variable && is_string($expr->name)) {
            return $this->typeOfReceiver($expr, $state);
        }
        return null;
    }

    /**
     * T-03 Reflection 目标登记：
     * - ReflectionFunction('f') / ReflectionMethod('C','m') 字面量（或 stringLiterals 变量）可解析 → 'ok:<logicalId>'；
     * - 目标名受污点控制（$_GET 直接或中转变量）→ 'dynamic'（invoke 时 CANDIDATE）；
     * - 其余不可知 → null。
     * @return string|null
     */
    private function reflectionTargetOf(Node\Expr\New_ $node, array $state): ?string
    {
        if (!$node->class instanceof Node\Name) {
            return null;
        }
        $short = strtolower($node->class->getLast());
        if (!in_array($short, ['reflectionfunction', 'reflectionmethod'], true)) {
            return null;
        }
        $args = CallArgs::of($node);
        $literal = static function (Node\Expr $expr) use ($state): ?string {
            if ($expr instanceof Node\Scalar\String_) {
                return $expr->value;
            }
            if ($expr instanceof Node\Expr\Variable && is_string($expr->name)) {
                $lit = $state['stringLiterals']['$' . strtolower($expr->name)] ?? null;
                return is_string($lit) && $lit !== '' ? $lit : null;
            }
            return null;
        };
        if ($short === 'reflectionfunction') {
            if (!isset($args[0])) {
                return null;
            }
            $name = $literal($args[0]->value);
            if ($name !== null) {
                $id = $this->index->resolveFunctionTarget($name);
                return $id !== null ? 'ok:' . $id : null;
            }
            return $this->evalExpr($args[0]->value, $state)['kinds'] !== [] ? 'dynamic' : null;
        }
        // ReflectionMethod(C, m)：类来自字符串/ClassConstFetch/类型推断接收者，方法为字符串
        if (!isset($args[0], $args[1])) {
            return null;
        }
        $class = $this->receiverClassName($args[0]->value, $state);
        if ($class === null) {
            return $this->evalExpr($args[0]->value, $state)['kinds'] !== [] ? 'dynamic' : null;
        }
        $method = $literal($args[1]->value);
        if ($method === null) {
            return $this->evalExpr($args[1]->value, $state)['kinds'] !== [] ? 'dynamic' : null;
        }
        $id = $this->index->resolveStaticTarget($class, $method);
        if ($id !== null) {
            return 'ok:' . $id;
        }
        $targets = $this->index->resolveInstanceTargets($class, $method);
        return $targets !== [] ? 'ok:' . $targets[0] : null;
    }

    /** 接收者静态类型（M-P1）：形参类型声明 / $v = new X 赋值点 / $this->prop 构造注入属性表。 */
    private function typeOfReceiver(Node\Expr $receiver, array $state): ?string
    {
        if ($receiver instanceof Node\Expr\Variable && is_string($receiver->name)) {
            return $state['varTypes']['$' . strtolower($receiver->name)] ?? null;
        }
        // M2.1 内联 new 接收者：(new Terminal())->exec() ——new 表达式类名即接收者类型
        if ($receiver instanceof Node\Expr\New_ && $receiver->class instanceof Node\Name) {
            return $this->index->resolveTypeHintToFqcn($receiver->class->toString(), (string) ($state['class'] ?? ''));
        }
        if ($receiver instanceof Node\Expr\PropertyFetch
            && $receiver->var instanceof Node\Expr\Variable
            && strtolower((string) $receiver->var->name) === 'this'
            && $receiver->name instanceof Node\Identifier
            && ($state['class'] ?? null) !== null) {
            $key = strtolower((string) $state['class']) . '\\' . strtolower($receiver->name->toString());
            if (isset($this->classPropTypes[$key])) {
                return $this->classPropTypes[$key];
            }
            // M-P1 构造器属性提升兜底（$this->gw = $gw 赋值不存在时）
            return $this->promotedPropertyType((string) $state['class'], strtolower($receiver->name->toString()));
        }
        return null;
    }

    /** 构造器提升属性类型（按类名缓存；FQCN 小写归一后匹配 callables 的 __construct params）。 */
    private function promotedPropertyType(string $classFqcn, string $propLower): ?string
    {
        $classLower = strtolower(ltrim($classFqcn, '\\'));
        if (!isset($this->promotedCache[$classLower])) {
            $this->promotedCache[$classLower] = [];
            foreach ($this->callables as $meta) {
                if (strtolower((string) ($meta['class'] ?? '')) !== $classLower
                    || strtolower((string) ($meta['name'] ?? '')) !== '__construct') {
                    continue;
                }
                $ctor = $meta['node'] ?? null;
                if (!$ctor instanceof Node\Stmt\ClassMethod) {
                    continue;
                }
                foreach ($ctor->params as $param) {
                    if ($param instanceof Node\Param && method_exists($param, 'isPromoted') && $param->isPromoted()
                        && $param->type instanceof Node\Name && !$param->type->isSpecialClassName()
                        && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                        $this->promotedCache[$classLower][strtolower($param->var->name)] =
                            $this->index->resolveTypeHintToFqcn($param->type->toString(), $classFqcn);
                    }
                }
                break;
            }
        }
        return $this->promotedCache[$classLower][$propLower] ?? null;
    }

    /** 下标读取的基座污点：仅整组键/超全局，不做字面槽聚合（保槽隔离语义）。 @return list<string> */
    private function wholeVarKinds(Node\Expr $var, array $state): array
    {
        if ($var instanceof Node\Expr\Variable && is_string($var->name)) {
            if (in_array(strtolower($var->name), TaintRules::SUPER_GLOBALS, true)) {
                return self::KINDS;
            }
            return $state['tainted']['$' . strtolower($var->name)]['kinds'] ?? [];
        }
        return $this->evalExpr($var, $state)['kinds'];
    }

    /**
     * 污点键：标量 `'$var'` / 属性键；数组元素按字面下标路径 `'$var[k][k2]'`，
     * 动态/缺省下标记 `[*]`（读=该前缀任意槽并集；写=落入 base[*] 标记）。
     */
    private function varKeyOf(Node\Expr $var): ?string
    {
        if ($var instanceof Node\Expr\Variable && is_string($var->name)) {
            return '$' . strtolower($var->name);
        }
        if ($var instanceof Node\Expr\ArrayDimFetch) {
            $base = $this->varKeyOf($var->var);
            if ($base === null) {
                return null;
            }
            $dim = $var->dim !== null ? $this->dimLiteral($var->dim) : null;
            return $base . '[' . ($dim ?? '*') . ']';
        }
        if ($var instanceof Node\Expr\PropertyFetch || $var instanceof Node\Expr\NullsafePropertyFetch) {
            return strtolower($this->print($var));
        }
        return null;
    }

    /** 字面下标归一：字符串原样（PHP 键大小写敏感）、数值归一整型；非字面返回 null（动态）。 */
    private function dimLiteral(?Node\Expr $dim): ?string
    {
        if ($dim === null) {
            return null;
        }
        if ($dim instanceof Node\Scalar\String_) {
            $value = $dim->value;
        } elseif ($dim instanceof Node\Scalar\LNumber) {
            $value = (string) $dim->value;
        } elseif ($dim instanceof Node\Scalar\DNumber) {
            $value = (string) $dim->value;
        } elseif ($dim instanceof Node\Expr\UnaryMinus && $dim->expr instanceof Node\Scalar\LNumber) {
            $value = '-' . $dim->expr->value;
        } elseif ($dim instanceof Node\Expr\ConstFetch && $dim->name->isSpecialClassName()) {
            $value = strtolower($dim->name->toString());
        } else {
            return null;
        }
        if (is_numeric($value)) {
            $int = (string) (int) $value;
            if ($int === $value) {
                return $int;
            }
        }
        return $value;
    }

    private function isNumericFilter(Node\Expr\CallLike $node): bool
    {
        $args = CallArgs::of($node);
        if (count($args) < 2 || !($args[1]->value instanceof Node\Expr\ConstFetch)) {
            return false;
        }
        $name = strtoupper((string) $args[1]->value->name);
        return str_contains($name, 'FILTER_VALIDATE_INT') || str_contains($name, 'FILTER_VALIDATE_FLOAT');
    }

    private function callName(Node\Expr\FuncCall $node, array $state = []): ?string
    {
        if ($node->name instanceof Node\Name) {
            return $node->name->toString();
        }
        if ($node->name instanceof Node\Expr\Variable && is_string($node->name->name)) {
            $lit = $state['stringLiterals']['$' . strtolower($node->name->name)] ?? null;
            if (is_string($lit) && $lit !== '') {
                return $lit;
            }
        }
        return null;
    }

    private function staticClassName(Node\Expr\StaticCall $node, array $state = []): string
    {
        if ($node->class instanceof Node\Name) {
            $text = $node->class->toString();
            if (in_array(strtolower($text), ['self', 'static'], true)) {
                return (string) ($state['class'] ?? $text);
            }
            if (strtolower($text) === 'parent') {
                return $this->staticClassNameOf($node->class, $state);
            }
            return $this->index->resolveTypeHintToFqcn($text, (string) ($state['class'] ?? ''));
        }
        return $this->print($node->class);
    }

    /** `$_FILES[<任意>]['tmp_name']` 形态识别（ArrayDimFetch 字面下标）。 */
    private function isFilesTmpName(Node\Expr\ArrayDimFetch $node): bool
    {
        return $node->var instanceof Node\Expr\ArrayDimFetch
            && $node->var->var instanceof Node\Expr\Variable
            && is_string($node->var->var->name)
            && strtolower($node->var->var->name) === '_files'
            && $node->dim instanceof Node\Scalar\String_
            && strtolower($node->dim->value) === 'tmp_name';
    }

    /**
     * M-defect2：$GLOBALS[...] 顶层取键识别（仅一层下标；嵌套 $GLOBALS['a']['b'] 的
     * 顶层键 a 仍按存储接管，内层由槽位语义处理）。返回键字面量；动态键返回 '*'；
     * 非 $GLOBALS 取值返回 null。
     */
    private function globalsDimLiteral(Node\Expr\ArrayDimFetch $node): ?string
    {
        if (!$node->var instanceof Node\Expr\Variable
            || !is_string($node->var->name)
            || strtolower($node->var->name) !== 'globals') {
            return null;
        }
        if ($node->dim === null) {
            return null; // 空下标（追加语义）不在读路径出现，按非键形态处理
        }
        $dim = $this->dimLiteral($node->dim);
        return $dim ?? '*';
    }

    private function sinkKind(string $type): string
    {
        if (str_starts_with($type, 'SQL')) {
            return 'sql';
        }
        if ($type === 'COMMAND_INJECTION') {
            return 'cmd';
        }
        if ($type === 'XSS') {
            return 'xss';
        }
        if (str_starts_with($type, 'PATH_TRAVERSAL')
            || $type === 'FILE_INCLUSION'
            || $type === 'ARBITRARY_FILE_WRITE') {
            return 'file';
        }
        return 'generic';
    }

    /** @param array<string, mixed> 部分规则字段 */
    private function rule(string $ruleCode, string $type, string $severity): array
    {
        return ['rule' => $ruleCode, 'type' => $type, 'severity' => $severity];
    }

    /** @param list<string> $kinds */
    private function result(array $kinds): array
    {
        return ['kinds' => array_values(array_unique($kinds)), 'sanitized' => [], 'sanitizers' => []];
    }

    private function isFrameworkHelperFile(string $file): bool
    {
        $norm = str_replace('\\', '/', strtolower($file));
        if ($norm === '') {
            return false;
        }
        return str_ends_with($norm, '/thinkphp/helper.php')
            || str_contains($norm, '/vendor/topthink/')
            || (str_ends_with($norm, '/helpers.php') && str_contains($norm, '/laravel/'));
    }

    private function isControllerCallable(array $state): bool
    {
        if (($state['visibility'] ?? 'public') !== 'public') {
            return false;
        }
        $class = (string) ($state['class'] ?? '');
        $short = str_contains($class, '\\') ? substr($class, strrpos($class, '\\') + 1) : $class;
        $file = str_replace('\\', '/', (string) ($state['file'] ?? ''));
        return str_ends_with(strtolower($short), 'controller')
            || str_contains(strtolower($file), '/controller/')
            || str_contains(strtolower($file), '/controllers/');
    }

    /** @param array{kinds: list<string>, sanitized: list<string>, sanitizers?: list<string>} $result */
    private function shouldReportControllerHtmlXss(Node\Expr $expr, array $result, array $state): bool
    {
        if (!$this->isControllerCallable($state)) {
            return false;
        }
        if (!in_array('xss', $result['kinds'], true)) {
            return false;
        }
        return $this->exprCarriesHtml($expr, $state);
    }

    private function exprCarriesHtml(Node\Expr $expr, array $state): bool
    {
        if ($this->exprLooksLikeHtml($expr)) {
            return true;
        }
        $key = $this->varKeyOf($expr);
        return $key !== null && !empty($state['htmlTainted'][$key]);
    }

    private function exprLooksLikeHtml(Node\Expr $expr): bool
    {
        if ($expr instanceof Node\Scalar\String_ && str_contains($expr->value, '<')) {
            return true;
        }
        if ($expr instanceof Node\Scalar\Encapsed) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\Scalar\EncapsedStringPart && str_contains($part->value, '<')) {
                    return true;
                }
                if ($part instanceof Node\Expr && $this->exprLooksLikeHtml($part)) {
                    return true;
                }
            }
            return false;
        }
        if ($expr instanceof Node\Expr\BinaryOp) {
            return $this->exprLooksLikeHtml($expr->left) || $this->exprLooksLikeHtml($expr->right);
        }
        return false;
    }

    /**
     * ThinkPHP 缓存驱动在无 Web Source 时的 unserialize/写文件：降为 CANDIDATE，避免当作用户输入 PROVEN。
     *
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    private function demoteFrameworkLibraryNoise(array $findings): array
    {
        foreach ($findings as &$finding) {
            $file = str_replace('\\', '/', strtolower((string) ($finding['file'] ?? '')));
            $type = (string) ($finding['type'] ?? '');
            if (!str_contains($file, '/think/cache/') && !str_contains($file, 'thinkphp/library/think/cache')) {
                continue;
            }
            if (!in_array($type, ['UNSAFE_DESERIALIZATION', 'ARBITRARY_FILE_WRITE'], true)) {
                continue;
            }
            if (($finding['verdict'] ?? '') !== 'PROVEN') {
                continue;
            }
            if ($this->traceHasWebSource($finding['trace'] ?? [])) {
                continue;
            }
            $finding['verdict'] = 'CANDIDATE';
            $finding['severity'] = 'medium';
            $finding['confidence'] = ConfidenceScale::CANDIDATE;
        }
        unset($finding);
        return $findings;
    }

    /** @param list<array<string, mixed>> $trace */
    private function traceHasWebSource(array $trace): bool
    {
        foreach ($trace as $step) {
            if (($step['kind'] ?? '') !== 'source') {
                continue;
            }
            $expr = strtolower((string) ($step['expr'] ?? ''));
            if (str_contains($expr, '_get') || str_contains($expr, '_post')
                || str_contains($expr, '_request') || str_contains($expr, '_cookie')
                || str_contains($expr, 'input(') || str_contains($expr, 'request(')
                || str_contains($expr, '->param') || str_contains($expr, '->get(')) {
                return true;
            }
        }
        return false;
    }

    private function snippet(Node $node): string
    {
        try {
            return substr($this->printer->prettyPrintExpr($node instanceof Node\Expr ? $node : $node), 0, 200);
        } catch (\Throwable) {
            return $node->getType();
        }
    }

    private function print(Node $node): string
    {
        try {
            return $this->printer->prettyPrintExpr($node);
        } catch (\Throwable) {
            return $node->getType();
        }
    }

    private function relativePath(string $file): string
    {
        $root = rtrim(str_replace('\\', '/', $this->projectPath), '/');
        $path = str_replace('\\', '/', $file);
        if (str_starts_with($path, $root . '/')) {
            return substr($path, strlen($root) + 1);
        }
        return ltrim($path, '/');
    }

    /**
     * @param list<array<string, mixed>> $findings
     * @return list<array<string, mixed>>
     */
    private function dedup(array $findings): array
    {
        // 同 ruleCode|file|line 多来源（多实参/污点与 Sink 命中竞争）取档位最高者：
        // PROVEN > CANDIDATE > 其余（SANITIZED/NOT_REACHABLE 证据行）
        $rank = static function (string $verdict): int {
            if ($verdict === 'PROVEN') {
                return 3;
            }
            return $verdict === 'CANDIDATE' ? 2 : 1;
        };
        $byKey = [];
        foreach ($findings as $finding) {
            $key = $finding['ruleCode'] . '|' . $finding['file'] . '|' . $finding['line'];
            if (!isset($byKey[$key])
                || $rank((string) $finding['verdict']) > $rank((string) $byKey[$key]['verdict'])) {
                $byKey[$key] = $finding;
            }
        }
        return array_values($byKey);
    }
}
