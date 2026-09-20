<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Taint;

use AICodeaudit\PhpAnalysisWorker\Symbol\SymbolIndex;
use AICodeaudit\PhpAnalysisWorker\Ast\CallArgs;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\Parser;
use PhpParser\ParserFactory;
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
 * （call-string-lite，默认深度 <= 8，有图候选时可请求加深至 12，状态去重）；返回值经 fixpoint 传播。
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

    /** 本 run 生效的跨方法深度帽（analyze 入口按候选与请求解析）。 */
    private int $maxCallDepth = self::DEFAULT_MAX_CALL_DEPTH;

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

    /** @var array<string, array<string, mixed>> 静态属性污点槽：'fqcn::$prop'（小写）=> {kinds, trace}（Q2 跨方法） */
    private array $staticPropTaint = [];

    /** @var array<string, list<string>> 静态属性读者：键 => 读取该键的 callable logicalId（Q2 写后读重分析） */
    private array $staticPropReaders = [];

    /** @var array<string, array{node: Node\Stmt\ClassMethod|Node\Stmt\Function_, file: string, class: ?string, params: list<?string>}> */
    private array $callables = [];

    /** @var array<string, list<string>> logicalId => 返回污点档位（fixpoint 产物，Phase A2 使用） */
    private array $returnsTaint = [];

    public function __construct(private SymbolIndex $index, private string $projectPath)
    {
        $factory = new ParserFactory();
        $this->parser = method_exists($factory, 'createForNewestSupportedVersion')
            ? $factory->createForNewestSupportedVersion()
            : $factory->create(ParserFactory::PREFER_PHP7);
        $this->printer = new Standard();
    }

    /**
     * 跨方法污点深度帽：无候选强制 ≤8；有非空 candidateSinkMethods 时允许请求 1..12。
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
        if (!$hasCandidates) {
            if ($requestedInt === null) {
                return self::DEFAULT_MAX_CALL_DEPTH;
            }
            return max(1, min(self::DEFAULT_MAX_CALL_DEPTH, $requestedInt));
        }
        if ($requestedInt === null) {
            return self::DEFAULT_MAX_CALL_DEPTH;
        }
        return max(1, min(self::ABSOLUTE_MAX_CALL_DEPTH, $requestedInt));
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
        $this->maxCallDepth = self::resolveMaxCallDepth($context);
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

        // Phase B：沿污点实参重分析被调方法（状态去重 + 深度帽）
        $visited = [];
        while ($queue !== []) {
            $site = array_shift($queue);
            if ($site['depth'] >= $this->maxCallDepth) {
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
        $findings = $this->filterGraphCandidates($this->dedup($findings), $context['candidateSinkMethods'] ?? null);
        return $this->applyReachability($findings, $context);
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
            $finding['entryReach'] = $this->entryReachForSink(
                $logicalId,
                $entries,
                $entryMetadata,
                $adjacency
            );
            $reach = $finding['entryReach'];
            if (is_array($reach) && count($reach) >= self::MAX_ENTRY_REACH) {
                $finding['entryReachTruncated'] = true;
            } elseif (is_array($reach) && $reach === [] && isset($reachable[$logicalId])) {
                $finding['entryReachTruncated'] = true;
            }
            if (isset($reachable[$logicalId])) {
                continue;
            }
            $finding['verdict'] = 'NOT_REACHABLE';
            $finding['severity'] = 'low';
            $finding['confidence'] = ConfidenceScale::NEGATIVE;
            $finding['message'] = 'Sink 命中且污点可证，但所在方法不在入口（路由/控制器公开方法/文件顶层）'
                . '可达链路上，仅保留证据行。';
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
     * @return list<array<string, mixed>>
     */
    private function entryReachForSink(
        string $sinkLogicalId,
        array $entries,
        array $entryMetadata,
        array $adjacency
    ): array {
        $chains = [];
        $seen = [];
        foreach (array_keys($entries) as $entryId) {
            if (count($chains) >= self::MAX_ENTRY_REACH) {
                break;
            }
            $path = $this->findEntryPath($entryId, $sinkLogicalId, $adjacency);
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
            $action = (string) ($route['action'] ?? '');
            $sep = strpos($action, '@');
            if ($sep === false || $sep === 0 || $sep + 1 >= strlen($action)) {
                continue;
            }
            $class = substr($action, 0, $sep);
            $method = substr($action, $sep + 1);
            $resolved = $this->index->resolveStaticTarget($class, $method);
            if ($resolved === null && !str_contains($class, '\\')) {
                $short = $this->index->classByShortName[strtolower($class)] ?? null;
                if ($short !== null && $short !== '') {
                    $resolved = $this->index->resolveStaticTarget($short, $method);
                }
            }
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
     * 路由 action（"Controller@method" / "Fqcn\Controller@method"）→ 方法 logicalId。
     *
     * @param list<array<string, mixed>> $routes
     * @return list<string>
     */
    private function routeEntryIds(array $routes): array
    {
        $ids = [];
        foreach ($routes as $route) {
            $action = (string) ($route['action'] ?? '');
            $sep = strpos($action, '@');
            if ($sep === false || $sep === 0 || $sep + 1 >= strlen($action)) {
                continue;
            }
            $class = substr($action, 0, $sep);
            $method = substr($action, $sep + 1);
            $resolved = $this->index->resolveStaticTarget($class, $method);
            if ($resolved === null && !str_contains($class, '\\')) {
                $short = $this->index->classByShortName[strtolower($class)] ?? null;
                if ($short !== null && $short !== '') {
                    $resolved = $this->index->resolveStaticTarget($short, $method);
                }
            }
            if ($resolved !== null) {
                $ids[] = $resolved;
            }
        }
        return $ids;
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
            // M-P1 实例类型推断（§6.4）：形参类型声明 + $v = new X 赋值点 + 动态名字面量
            'varTypes' => $this->initialVarTypes($meta['node']),
            'stringLiterals' => [],
        ];
        $stmts = $meta['node']->stmts ?? [];
        $this->walkStmts($stmts, $state);
        return [
            'findings' => $state['findings'],
            'callSites' => $state['callSites'],
            'returnKinds' => $state['returnKinds'],
            'returnCalls' => $state['returnCalls'],
        ];
    }

    /** @return array<string, string> '$var' 小写 => 类型 FQCN（形参类型声明，self/static/parent 除外） */
    private function initialVarTypes(Node\Stmt\ClassMethod|Node\Stmt\Function_ $node): array
    {
        $types = [];
        foreach ($node->params as $param) {
            if ($param instanceof Node\Param
                && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)
                && $param->type instanceof Node\Name && !$param->type->isSpecialClassName()) {
                $types['$' . strtolower($param->var->name)] = $param->type->toString();
            }
        }
        return $types;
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
            // Q2 路径敏感净化：is_int/is_numeric/ctype_digit 守卫分支内按「整数化已确认」
            // 清 sql 档（§6.5.2 数字上下文强约束），仅作用于命中守卫的 then 分支，分支外保留
            $numericGuarded = $this->numericGuardVars($stmt->cond);
            if ($numericGuarded !== []) {
                $savedTainted = $state['tainted'];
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
                $this->walkStmts($stmt->stmts, $state);
                $state['tainted'] = $savedTainted; // 分支结束恢复（守卫只在分支内成立）
            } else {
                $this->walkStmts($stmt->stmts, $state);
            }
            if ($stmt->else !== null) {
                $this->walkStmts($stmt->else->stmts, $state);
            }
            foreach ($stmt->elseifs as $elseif) {
                $this->evalExpr($elseif->cond, $state);
                $this->walkStmts($elseif->stmts, $state);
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
            return $text;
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
            if (count($args) < 3 || !($args[2]->value instanceof Node\Expr\ConstFetch)) {
                continue;
            }
            if (strtolower((string) $args[2]->value->name) !== 'true') {
                continue;
            }
            $key = $this->varKeyOf($args[0]->value);
            if ($key !== null && isset($state['tainted'][$key])) {
                $state['sanitized'][$key] = true;
                unset($state['tainted'][$key]);
            }
        }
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
            return $clean;
        }
        if ($node instanceof Node\Expr\ArrayDimFetch) {
            // $_FILES[...]['tmp_name']：服务端生成的临时路径（/tmp/phpXXXX），非攻击者可控；
            // name/type 等其余下标仍按污点处理（评测集 syn-safe-unsafe-file-upload 暴露的误报）
            if ($this->isFilesTmpName($node)) {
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
            return $result;
        }
        if ($node instanceof Node\Expr\AssignOp) {
            return $this->result(array_merge(
                $this->evalExpr($node->expr, $state)['kinds'],
                $this->evalExpr($node->var, $state)['kinds']
            ));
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
            if ($this->isRequestSource($node->var, $method)) {
                return $this->result(self::KINDS);
            }
            return $this->evalCall($node, '->' . $method, $state);
        }
        if ($node instanceof Node\Expr\Include_) {
            // include/require 是表达式节点（Stmt\Expression 包裹），变量路径即文件包含 Sink
            $result = $this->evalExpr($node->expr, $state);
            $this->checkSinkKinds($this->rule('php-file-inclusion', 'FILE_INCLUSION', 'high'), 'file', $result, $state, $node->getStartLine(), $node->expr);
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
            // §6.5.1「闭包 use 捕获：捕获即传播」：闭包体内联近似分析——
            // Closure 按 use 白名单带入捕获变量污点（含数组槽前缀），未捕获的外层污点按
            // PHP 作用域语义不可见；ArrowFunction 按值自动捕获全量带入；
            // 形参视为无污点（调用点不可知，保守）；findings/callSites 与外层共享
            $closureState = $state;
            if ($node instanceof Node\Expr\Closure) {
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
            return $clean;
        }
        return $clean;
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
        // 用户自定义同名函数遮蔽时降级为普通调用（不误当框架 Source）
        if (in_array($short, TaintRules::SOURCE_FUNCTIONS, true)) {
            $shadowed = $this->resolveCallees($node, $target, $state)[0] ?? null;
            if ($shadowed === null || !isset($this->callables[$shadowed])) {
                return $this->result(self::KINDS);
            }
        }
        // 已知标量变换：返回值非攻击者可控载荷，污点在此截断
        if (in_array($short, TaintRules::SAFE_TRANSFORMS, true)) {
            return ['kinds' => [], 'sanitized' => [], 'sanitizers' => []];
        }
        // php://input 直读
        if ($short === 'file_get_contents') {
            $args = CallArgs::of($node);
            if (isset($args[0]) && $args[0]->value instanceof Node\Scalar\String_
                && str_contains($args[0]->value->value, 'php://input')) {
                return $this->result(self::KINDS);
            }
        }

        $argResults = [];
        $nodeArgs = CallArgs::of($node);
        foreach ($nodeArgs as $arg) {
            $argResults[] = $this->evalExpr($arg->value, $state);
        }
        $unionKinds = [];
        $unionSanitized = [];
        $unionSanitizers = [];
        foreach ($argResults as $res) {
            $unionKinds = array_merge($unionKinds, $res['kinds']);
            $unionSanitized = array_merge($unionSanitized, $res['sanitized']);
            $unionSanitizers = array_merge($unionSanitizers, $res['sanitizers'] ?? []);
        }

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

        // 接收者污点透传（$tainted->format() 等，对象粗粒度）
        if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            $unionKinds = array_merge($unionKinds, $this->evalExpr($node->var, $state)['kinds']);
        }

        // 用户调用边：解析被调方并登记污点实参（Phase B 输入）。
        // M-P1：实例调用经类型推断可解析出多目标（接口实现并集/动态名候选），may 语义全登记；
        // call_user_func 数据实参从 index 1 起（index 0 是目标 spec）；__call 兜底目标的数据实参
        // 落入第二形参 $args（$obj->m($x) => __call('m', [$x])）
        $callees = $this->resolveCallees($node, $target, $state);
        $isDispatch = $node instanceof Node\Expr\FuncCall
            && in_array($this->callShortName($node, $state), ['call_user_func', 'call_user_func_array'], true);
        foreach ($callees as $callee) {
            if (!isset($this->callables[$callee])) {
                continue;
            }
            // 返回值污点传播：被调方 return 档位（fixpoint 产物）并入调用结果
            if (isset($this->returnsTaint[$callee])) {
                $unionKinds = array_merge($unionKinds, $this->returnsTaint[$callee]);
            }
            $magicCall = $this->isMagicCallCallee($callee);
            $taintedArgs = [];
            foreach ($argResults as $index => $res) {
                if ($res['kinds'] === [] || !isset($nodeArgs[$index])) {
                    continue;
                }
                $paramIndex = $index;
                if ($magicCall) {
                    $paramIndex = 1;
                } elseif ($isDispatch) {
                    $paramIndex = $index - 1;
                }
                if ($paramIndex < 0) {
                    continue;
                }
                $argExpr = $nodeArgs[$index]->value;
                $argKey = $this->varKeyOf($argExpr);
                $taintedArgs[] = [
                    'index' => $paramIndex,
                    'kinds' => $res['kinds'],
                    'sanitizers' => $res['sanitizers'] ?? [],
                    'trace' => $argKey !== null ? ($state['tainted'][$argKey]['trace'] ?? []) : [],
                ];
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

        // M-R3：`$fn(...)` 非字面量 / 不可解析 → 污点实参时产出 CANDIDATE（替换整段跳过）
        if ($node instanceof Node\Expr\FuncCall
            && $target === ''
            && $callees === []
            && $node->name instanceof Node\Expr\Variable
            && $unionKinds !== []) {
            $argExpr = isset($nodeArgs[0]) ? $nodeArgs[0]->value : $node;
            $origin = $this->exprOriginTrace($argExpr, $state);
            $state['findings'][] = $this->finding(
                $this->rule('php-code-execution', 'CODE_EXECUTION', 'critical'),
                'CANDIDATE',
                ConfidenceScale::CANDIDATE,
                $state,
                $node->getStartLine(),
                $argExpr,
                $origin,
                $unionSanitizers
            );
        }

        return [
            'kinds' => array_values(array_unique($unionKinds)),
            'sanitized' => array_values(array_unique($unionSanitized)),
            'sanitizers' => array_values(array_unique($unionSanitizers)),
        ];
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
                $dynamicKinds = [];
                foreach ($rhs->items as $item) {
                    if ($item === null) {
                        continue;
                    }
                    $itemResult = $this->evalExpr($item->value, $state);
                    $slot = $item->key !== null ? $this->dimLiteral($item->key) : null;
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
        // M-P1 类型/字面量追踪：$v = new X（类型）、$v = 'lit'（动态名）、$this->prop = new X（类属性表）
        if ($var instanceof Node\Expr\Variable && is_string($var->name)) {
            $key = '$' . strtolower($var->name);
            if ($rhs instanceof Node\Expr\New_ && $rhs->class instanceof Node\Name
                && !$rhs->class->isSpecialClassName()) {
                $state['varTypes'][$key] = $rhs->class->toString();
                unset($state['stringLiterals'][$key]);
            } elseif ($rhs instanceof Node\Scalar\String_) {
                $state['stringLiterals'][$key] = $rhs->value;
            } elseif (($containerClass = $this->containerMakeClass($rhs)) !== null) {
                // Q2 服务容器构造点：app(X::class)/App::make(X::class)/Container::get(X::class)
                $state['varTypes'][$key] = $containerClass;
                unset($state['stringLiterals'][$key]);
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
            } else {
                unset($state['tainted'][$key]);
                if ($result['sanitized'] !== []) {
                    $state['sanitized'][$key] = true;
                }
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
        if (($rule['argFilter'] ?? null) === 'fgcScheme') {
            // file_get_contents：实参/来源链含 URL scheme 字面量证据（http://、gopher://、php://filter 等）
            // 改判 php-ssrf，否则维持路径读取——区分「用户可控 URL」与「用户可控路径」两种攻击面
            if (!isset($args[0])) {
                return;
            }
            $effRule = $this->hasUrlSchemeEvidence($args[0]->value, $state)
                ? $this->rule('php-ssrf', 'SSRF', 'high')
                : $rule;
            $result = $this->evalExpr($args[0]->value, $state);
            $this->checkSinkKinds($effRule, $this->sinkKind((string) $effRule['type']), $result, $state, $line, $args[0]->value);
            return;
        }

        foreach ($args as $arg) {
            $result = $this->evalExpr($arg->value, $state);
            $this->checkSinkKinds($rule, $sinkKind, $result, $state, $line, $arg->value);
        }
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
            if (!empty($result['dynamic'])) {
                // §6.5.1 可变变量（$$name）路径：污点可证但目标动态，降级 CANDIDATE 不入 PROVEN/HIGH
                $state['findings'][] = $this->finding($rule, 'CANDIDATE', ConfidenceScale::CANDIDATE, $state, $line, $argExpr, $origin, $sanitizers);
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
        if ($expr instanceof Node\Scalar\Encapsed) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\Expr) {
                    $found = $this->exprOriginTrace($part, $state);
                    if ($found !== []) {
                        return $found;
                    }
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
        return [
            'ruleCode' => $rule['rule'],
            'type' => $rule['type'],
            'severity' => $verdict === 'PROVEN'
                ? $rule['severity']
                : ($verdict === 'CANDIDATE' ? 'medium' : 'low'),
            'verdict' => $verdict,
            'confidence' => $confidence,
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
                if ($node->name instanceof Node\Expr\Variable && is_string($node->name->name)) {
                    $lit = $state['stringLiterals']['$' . strtolower($node->name->name)] ?? null;
                    if (is_string($lit) && $lit !== '') {
                        $id = $this->index->resolveFunctionTarget($lit);
                        return $id !== null ? [$id] : [];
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
            $id = $this->index->resolveFunctionTarget($target);
            return $id !== null ? [$id] : [];
        }
        if ($node instanceof Node\Expr\StaticCall) {
            $sep = strpos($target, '::');
            if ($sep === false) {
                return [];
            }
            $id = $this->index->resolveStaticTarget(substr($target, 0, $sep), substr($target, $sep + 2));
            return $id !== null ? [$id] : [];
        }
        if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            if ($node->var instanceof Node\Expr\Variable && is_string($node->var->name)
                && strtolower($node->var->name) === 'this' && $state['class'] !== null) {
                return $this->index->resolveInstanceTargets((string) $state['class'], ltrim($target, '->'));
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
            $method = $node->name instanceof Node\Identifier ? $node->name->toString() : '';
            if ($method === '') {
                return [];
            }
            return $this->index->resolveInstanceTargets($receiverType, $method);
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

    /** __call 魔术兜底目标（logicalId 尾段 #Class::__call / #__call）。 */
    private function isMagicCallCallee(string $logicalId): bool
    {
        $tail = substr($logicalId, (int) strrpos($logicalId, '#') + 1);
        return $tail === '__call' || str_ends_with($tail, '::__call');
    }

    /**
     * call_user_func(_array) 目标合成（M-P1 污点侧，与 extractor 图侧同口径）：
     * 'fn' / 'Cls::m' 字符串与 [$obj|'Cls'|Cls::class, 'm'] 数组形态。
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
            if (str_contains($spec->value, '::')) {
                [$class, $method] = explode('::', $spec->value, 2);
                $id = $this->index->resolveStaticTarget($class, $method);
                return $id !== null ? [$id] : [];
            }
            $id = $this->index->resolveFunctionTarget($spec->value);
            return $id !== null ? [$id] : [];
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

    /** 接收者静态类型（M-P1）：形参类型声明 / $v = new X 赋值点 / $this->prop 构造注入属性表。 */
    private function typeOfReceiver(Node\Expr $receiver, array $state): ?string
    {
        if ($receiver instanceof Node\Expr\Variable && is_string($receiver->name)) {
            return $state['varTypes']['$' . strtolower($receiver->name)] ?? null;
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
                        $this->promotedCache[$classLower][strtolower($param->var->name)] = $param->type->toString();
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
            return $text;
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
