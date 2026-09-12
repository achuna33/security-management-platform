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
 * （call-string-lite，深度 <= 8，状态去重）；返回值传播为已知限制。
 * verdict：PROVEN（完整 Source→Sink 链）/ SANITIZED（Sink 命中但有效档被清，
 * 仅证据行，由 Java 侧落库闸门过滤为不落漏洞行）。
 */
final class TaintEngine
{
    private const KINDS = ['sql', 'xss', 'cmd', 'file', 'generic'];
    private const MAX_CALL_DEPTH = 8;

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
     * @param list<string> $files 绝对路径
     * @param array{routes?: list<array<string, mixed>>, calls?: list<array<string, mixed>>, framework?: string,
     *        asts?: array<string, ?list<PhpParser\Node\Stmt>>} $context
     *        路径敏感 NOT_REACHABLE 上下文：routes（路由 facts）与 calls（已解析调用边）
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

        // Phase A1：全部调用点以干净参数分析，收集直接发现、污点调用边与返回污点材料
        $analyses = [];
        foreach ($this->callables as $logicalId => $meta) {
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
            foreach ($this->callables as $meta) {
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
            if ($site['depth'] >= self::MAX_CALL_DEPTH) {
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

        return $this->applyReachability($this->dedup($findings), $context);
    }

    // ---------------------------------------------------------------- 路径敏感可达性（§8.2 降误报）

    /**
     * 入口集：文件顶层作用域 + 路由 action 解析 + 控制器公开方法（框架项目）；
     * vanilla 项目（framework NONE 等）保守取全部公开方法。
     * 沿已解析调用边 BFS 得可达闭包；Sink 所在方法不可达时 PROVEN → NOT_REACHABLE
     * 证据行（severity low、confidence 封顶 0.30；Java 侧闸门保证不落漏洞行）。
     *
     * @param list<array<string, mixed>> $findings
     * @param array{routes?: list<array<string, mixed>>, calls?: list<array<string, mixed>>, framework?: string} $context
     * @return list<array<string, mixed>>
     */
    private function applyReachability(array $findings, array $context): array
    {
        $framework = strtoupper((string) ($context['framework'] ?? 'NONE'));
        $entries = [];
        foreach ($this->callables as $logicalId => $meta) {
            if (str_ends_with($logicalId, '#file-scope')) {
                $entries[$logicalId] = true;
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
            if ($framework === 'LARAVEL' || $framework === 'THINKPHP') {
                if ($isController) {
                    $entries[$logicalId] = true;
                }
            } else {
                $entries[$logicalId] = true; // 未知/vanilla 框架：公开方法保守视为入口
            }
        }
        foreach ($this->routeEntryIds($context['routes'] ?? []) as $id) {
            $entries[$id] = true;
        }

        $adjacency = [];
        foreach (($context['calls'] ?? []) as $call) {
            $caller = (string) ($call['callerLogicalId'] ?? '');
            $callee = (string) ($call['calleeLogicalId'] ?? '');
            if ($caller !== '' && $callee !== '') {
                $adjacency[$caller][] = $callee;
            }
        }
        $reachable = $entries;
        $queue = array_keys($entries);
        while ($queue !== []) {
            $current = array_shift($queue);
            foreach ($adjacency[$current] ?? [] as $next) {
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
            if ($logicalId === '' || isset($reachable[$logicalId])) {
                continue;
            }
            $finding['verdict'] = 'NOT_REACHABLE';
            $finding['severity'] = 'low';
            $finding['confidence'] = 0.30;
            $finding['message'] = 'Sink 命中且污点可证，但所在方法不在入口（路由/控制器公开方法/文件顶层）'
                . '可达链路上，仅保留证据行。';
        }
        unset($finding);
        return $findings;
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
            $this->walkStmts($stmt->stmts, $state);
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
            $name = $this->callName($expr);
            return $name === null ? null : $this->resolveCallee($expr, $name, $state);
        }
        if ($expr instanceof Node\Expr\StaticCall) {
            $method = $expr->name instanceof Node\Identifier ? $expr->name->toString() : $this->print($expr->name);
            return $this->resolveCallee($expr, $this->staticClassName($expr) . '::' . $method, $state);
        }
        if ($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall) {
            $method = $expr->name instanceof Node\Identifier ? $expr->name->toString() : '';
            return $method !== '' ? $this->resolveCallee($expr, '->' . $method, $state) : null;
        }
        return null;
    }

    /** in_array($x, [...], true) 严格白名单守卫：清全档并标记（§6.5.2 第 3 类强约束）。 */
    private function applyWhitelistGuards(Node\Expr $cond, array &$state): void
    {
        foreach ($this->flattenBool($cond) as $part) {
            if (!$part instanceof Node\Expr\FuncCall) {
                continue;
            }
            $name = $this->callName($part);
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
        if ($node instanceof Node\Expr\Variable && is_string($node->name)) {
            $key = '$' . strtolower($node->name);
            if (in_array(strtolower($node->name), TaintRules::SUPER_GLOBALS, true)) {
                return $this->result(self::KINDS); // 超全局 Source（数组粗粒度）
            }
            if (isset($state['tainted'][$key])) {
                return [
                    'kinds' => $state['tainted'][$key]['kinds'],
                    'sanitized' => $state['tainted'][$key]['sanitized'] ?? [],
                    'sanitizers' => $state['tainted'][$key]['sanitizers'] ?? [],
                ];
            }
            return $clean;
        }
        if ($node instanceof Node\Expr\ArrayDimFetch) {
            // $_FILES[...]['tmp_name']：服务端生成的临时路径（/tmp/phpXXXX），非攻击者可控；
            // name/type 等其余下标仍按污点处理（评测集 syn-safe-unsafe-file-upload 暴露的误报）
            if ($this->isFilesTmpName($node)) {
                return $clean;
            }
            // 下标敏感读取：基座语义（超全局 Source/接收者污点）∪ 槽位路径污染
            $kinds = $this->evalExpr($node->var, $state)['kinds'];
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
            return $this->evalCall($node, $this->callName($node) ?? '', $state);
        }
        if ($node instanceof Node\Expr\StaticCall) {
            $method = $node->name instanceof Node\Identifier ? $node->name->toString() : $this->print($node->name);
            return $this->evalCall($node, $this->staticClassName($node) . '::' . $method, $state);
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
            return $clean; // 闭包体不跨作用域分析（已知限制）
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
            $shadowed = $this->resolveCallee($node, $target, $state);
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

        // 用户调用边：解析被调方并登记污点实参（Phase B 输入）
        $callee = $this->resolveCallee($node, $target, $state);
        if ($callee !== null && isset($this->callables[$callee])) {
            // 返回值污点传播：被调方 return 档位（fixpoint 产物）并入调用结果
            if (isset($this->returnsTaint[$callee])) {
                $unionKinds = array_merge($unionKinds, $this->returnsTaint[$callee]);
            }
            $taintedArgs = [];
            foreach ($argResults as $index => $res) {
                if ($res['kinds'] === [] || !isset($nodeArgs[$index])) {
                    continue;
                }
                $argExpr = $nodeArgs[$index]->value;
                $argKey = $this->varKeyOf($argExpr);
                $taintedArgs[] = [
                    'index' => $index,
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
        $origin = $this->originTraceOf($argExpr, $state);
        $sanitizers = $result['sanitizers'] ?? [];

        if ($active) {
            $state['findings'][] = $this->finding($rule, 'PROVEN', 0.92, $state, $line, $argExpr, $origin, $sanitizers);
            return;
        }
        if (($rule['sinkHit'] ?? false) === true) {
            // §7.3：代码执行类「Sink 命中即报，污点命中升高置信度」——无值流证明列为候选；
            // CANDIDATE 为正向档（severity=medium），不违反 §10.1「无值流不报 HIGH/PROVEN」红线
            $state['findings'][] = $this->finding($rule, 'CANDIDATE', 0.45, $state, $line, $argExpr, $origin, $sanitizers);
            return;
        }
        if ($result['sanitized'] !== [] && in_array($sinkKind, $result['sanitized'], true)
            && $this->hasSourceStep($origin)) {
            $state['findings'][] = $this->finding($rule, 'SANITIZED', 0.38, $state, $line, $argExpr, $origin, $sanitizers);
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
            $name = $this->callName($expr);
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
        return false;
    }

    private function resolveCallee(Node\Expr\CallLike $node, string $target, array $state): ?string
    {
        if ($node instanceof Node\Expr\FuncCall) {
            return $target === '' ? null : $this->index->resolveFunctionTarget($target);
        }
        if ($node instanceof Node\Expr\StaticCall) {
            $sep = strpos($target, '::');
            if ($sep === false) {
                return null;
            }
            return $this->index->resolveStaticTarget(substr($target, 0, $sep), substr($target, $sep + 2));
        }
        if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            if ($node->var instanceof Node\Expr\Variable && is_string($node->var->name)
                && strtolower($node->var->name) === 'this' && $state['class'] !== null) {
                return $this->index->resolveThisTarget($state['class'], ltrim($target, '->'));
            }
            return null;
        }
        return null;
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

    private function callName(Node\Expr\FuncCall $node): ?string
    {
        return $node->name instanceof Node\Name ? $node->name->toString() : null;
    }

    private function staticClassName(Node\Expr\StaticCall $node): string
    {
        if ($node->class instanceof Node\Name) {
            $text = $node->class->toString();
            return str_contains($text, '\\') ? substr($text, strrpos($text, '\\') + 1) : $text;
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
        if (str_starts_with($type, 'PATH_TRAVERSAL') || $type === 'FILE_INCLUSION') {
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
