<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Framework;

use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\Parser;
use PhpParser\ParserFactory;

/**
 * ThinkPHP 5.x 调度器 gadget 签名（CVE-2018-20062 形态）。
 * 入参必须是已解析的 ThinkPHP 根；不做嵌套目录发现。
 */
final class ThinkPhpCveDetector
{
    public const RULE_CODE = 'php-thinkphp-invokefunction-rce';
    public const MAX_FILE_BYTES = 524288;

    private const PATCH_REGEX_INNER = '^[A-Za-z](\\w|\\.)*$';
    private const PATCH_CALL_LITERAL = "preg_match('/^[A-Za-z](\\w|\\.)*$/', \$controller)";

    /** @var list<array{prefix: string, app: string, loader: string}> */
    private const TREES = [
        ['prefix' => 'thinkphp/library/think', 'app' => 'App.php', 'loader' => 'Loader.php'],
        ['prefix' => 'vendor/topthink/framework/library/think', 'app' => 'App.php', 'loader' => 'Loader.php'],
        ['prefix' => 'vendor/topthink/framework/src/think', 'app' => 'App.php', 'loader' => 'Loader.php'],
        ['prefix' => 'thinkphp/src/think', 'app' => 'App.php', 'loader' => 'Loader.php'],
    ];

    private NodeFinder $finder;
    private Parser $parser;

    public function __construct(?Parser $parser = null)
    {
        $this->finder = new NodeFinder();
        if ($parser !== null) {
            $this->parser = $parser;
            return;
        }
        $factory = new ParserFactory();
        $this->parser = method_exists($factory, 'createForNewestSupportedVersion')
            ? $factory->createForNewestSupportedVersion()
            : $factory->create(ParserFactory::PREFER_PHP7);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function detect(string $projectPath): array
    {
        $root = rtrim(str_replace('\\', '/', $projectPath), '/');
        $chosen = null;
        foreach (self::TREES as $tree) {
            $eval = $this->evaluateTree($root, $tree);
            if ($eval === null) {
                continue;
            }
            if ($eval['vulnerable']) {
                $chosen = $eval;
                break;
            }
        }
        if ($chosen === null || !$chosen['vulnerable']) {
            return [];
        }

        $rel = $chosen['appRel'];
        $line = $chosen['line'];
        $expr = sprintf(
            'controllerRegexAbsent=1; backslashClassInjection=1; publicInvokeFunction=1; bindParamsFromRequest=1; tree=%s',
            $chosen['prefix']
        );
        return [[
            'ruleCode' => self::RULE_CODE,
            'type' => 'FRAMEWORK_RCE',
            'severity' => 'high',
            'verdict' => 'PROVEN',
            'confidence' => \AICodeaudit\PhpAnalysisWorker\Taint\ConfidenceScale::PROVEN_TRACED,
            'file' => $rel,
            'line' => $line,
            'logicalId' => '',
            'methodName' => 'file-scope',
            'message' => 'CVE-2018-20062：ThinkPHP 5.x 未授权 RCE。已在 SAST 阶段证明调度器 gadget 成立——控制器名正则缺失或仅存在于注释；Loader 允许反斜杠完整类名；invokeFunction 公开且 bindParams 在空 vars 时读取 Request::param()/route()。无需等待 SCA。',
            'fix' => '升级 topthink/framework 至控制器名正则生效的版本（≥5.0.24 或厂商公告修复版），禁止注释掉 preg_match。',
            'sanitizers' => [],
            'trace' => [[
                'kind' => 'sink',
                'file' => $rel,
                'line' => $line,
                'expr' => $expr,
                'logicalId' => '',
            ]],
        ]];
    }

    /**
     * @param array{prefix: string, app: string, loader: string} $tree
     * @return array{vulnerable: bool, prefix: string, appRel: string, line: int}|null
     */
    private function evaluateTree(string $root, array $tree): ?array
    {
        $appPath = $root . '/' . $tree['prefix'] . '/' . $tree['app'];
        $loaderPath = $root . '/' . $tree['prefix'] . '/' . $tree['loader'];
        if (!is_file($appPath)) {
            return null;
        }
        $appCode = $this->readLimited($appPath);
        if ($appCode === null) {
            return null;
        }
        $loaderCode = is_file($loaderPath) ? $this->readLimited($loaderPath) : null;
        if ($loaderCode === null) {
            return null;
        }

        $appAst = $this->parse($appCode);
        $loaderAst = $this->parse($loaderCode);

        $patched = $appAst !== null
            ? $this->moduleHasExecutableControllerRegex($appAst)
            : $this->textHasExecutablePatchLiteral($appCode);
        if ($patched) {
            return ['vulnerable' => false, 'prefix' => $tree['prefix'], 'appRel' => $tree['prefix'] . '/' . $tree['app'], 'line' => 1];
        }

        $backslash = $loaderAst !== null
            ? $this->loaderAllowsBackslashClass($loaderAst)
            : $this->textHasBackslashClassInjection($loaderCode);
        $invoke = $appAst !== null
            ? $this->appHasPublicInvokeAndRequestBind($appAst)
            : $this->textHasPublicInvokeAndBind($appCode);
        if (!$backslash || !$invoke) {
            return null;
        }

        return [
            'vulnerable' => true,
            'prefix' => $tree['prefix'],
            'appRel' => $tree['prefix'] . '/' . $tree['app'],
            'line' => $this->signatureLine($appCode, $appAst),
        ];
    }

    private function readLimited(string $path): ?string
    {
        $size = @filesize($path);
        if ($size === false || $size > self::MAX_FILE_BYTES) {
            return null;
        }
        $code = @file_get_contents($path);
        return is_string($code) ? $code : null;
    }

    /** @return list<Node>|null */
    private function parse(string $code): ?array
    {
        try {
            $stmts = $this->parser->parse($code);
            return is_array($stmts) ? $stmts : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /** @param list<Node> $stmts */
    private function moduleHasExecutableControllerRegex(array $stmts): bool
    {
        $method = $this->findMethod($stmts, 'think\\App', 'module');
        if ($method === null || $method->stmts === null) {
            return false;
        }
        foreach ($this->finder->findInstanceOf($method->stmts, Node\Expr\FuncCall::class) as $call) {
            if (!$this->funcNameIs($call, 'preg_match')) {
                continue;
            }
            $args = $call->getArgs();
            if (count($args) < 2) {
                continue;
            }
            if (!$this->isControllerNameRegexExpr($args[0]->value)) {
                continue;
            }
            if ($args[1]->value instanceof Node\Expr\Variable) {
                return true;
            }
        }
        return false;
    }

    /** @param list<Node> $stmts */
    private function loaderAllowsBackslashClass(array $stmts): bool
    {
        $method = $this->findMethod($stmts, 'think\\Loader', 'getModuleAndClass');
        if ($method === null || $method->stmts === null) {
            return false;
        }
        foreach ($this->finder->findInstanceOf($method->stmts, Node\Stmt\If_::class) as $if) {
            if (!$this->isFalseNotIdenticalStrposBackslash($if->cond)) {
                continue;
            }
            $then = $if->stmts ?? [];
            foreach ($this->finder->findInstanceOf($then, Node\Expr\Assign::class) as $assign) {
                if ($assign->var instanceof Node\Expr\Variable && $assign->var->name === 'class'
                    && $assign->expr instanceof Node\Expr\Variable && $assign->expr->name === 'name') {
                    return true;
                }
            }
        }
        return false;
    }

    /** @param list<Node> $stmts */
    private function appHasPublicInvokeAndRequestBind(array $stmts): bool
    {
        $invokeFn = $this->findMethod($stmts, 'think\\App', 'invokeFunction');
        $invokeMethod = $this->findMethod($stmts, 'think\\App', 'invokeMethod');
        $publicInvoke = ($invokeFn !== null && $invokeFn->isPublic())
            || ($invokeMethod !== null && $invokeMethod->isPublic());
        if (!$publicInvoke) {
            return false;
        }
        $bind = $this->findMethod($stmts, 'think\\App', 'bindParams');
        if ($bind !== null && $bind->stmts !== null && $this->bindParamsReadsRequest($bind->stmts)) {
            return true;
        }
        foreach ([$invokeFn, $invokeMethod] as $method) {
            if ($method !== null && $method->stmts !== null && $this->bindParamsReadsRequest($method->stmts)) {
                return true;
            }
        }
        return false;
    }

    /** @param list<Node> $stmts */
    private function bindParamsReadsRequest(array $stmts): bool
    {
        $inEmptyGuard = false;
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\If_ && $this->isEmptyVars($stmt->cond)) {
                if ($this->containsRequestParamOrRoute($stmt->stmts ?? [])) {
                    return true;
                }
                $inEmptyGuard = true;
            }
        }
        return $inEmptyGuard && $this->containsRequestParamOrRoute($stmts);
    }

    /** @param list<Node> $nodes */
    private function containsRequestParamOrRoute(array $nodes): bool
    {
        foreach ($this->finder->findInstanceOf($nodes, Node\Expr\MethodCall::class) as $call) {
            if (!$call->name instanceof Node\Identifier) {
                continue;
            }
            $method = strtolower($call->name->toString());
            if ($method !== 'param' && $method !== 'route') {
                continue;
            }
            if ($this->isRequestInstance($call->var)) {
                return true;
            }
        }
        return false;
    }

    private function isRequestInstance(Node $expr): bool
    {
        if (!$expr instanceof Node\Expr\StaticCall) {
            return false;
        }
        if (!$expr->name instanceof Node\Identifier || strtolower($expr->name->toString()) !== 'instance') {
            return false;
        }
        $class = $expr->class;
        if ($class instanceof Node\Name) {
            $tail = strtolower($class->getLast());
            return $tail === 'request';
        }
        return false;
    }

    private function isEmptyVars(Node $cond): bool
    {
        if ($cond instanceof Node\Expr\BooleanNot && $cond->expr instanceof Node\Expr\Variable
            && $cond->expr->name === 'vars') {
            return true;
        }
        if ($cond instanceof Node\Expr\Empty_ && $cond->expr instanceof Node\Expr\Variable
            && $cond->expr->name === 'vars') {
            return true;
        }
        if ($cond instanceof Node\Expr\FuncCall && $this->funcNameIs($cond, 'empty')) {
            $args = $cond->getArgs();
            return isset($args[0]) && $args[0]->value instanceof Node\Expr\Variable
                && $args[0]->value->name === 'vars';
        }
        return false;
    }

    private function isFalseNotIdenticalStrposBackslash(Node $cond): bool
    {
        $left = null;
        $right = null;
        if ($cond instanceof Node\Expr\BinaryOp\NotIdentical || $cond instanceof Node\Expr\BinaryOp\NotEqual) {
            $left = $cond->left;
            $right = $cond->right;
        }
        if ($left === null || $right === null) {
            return false;
        }
        $strpos = null;
        if ($this->isFalseConst($left) && $right instanceof Node\Expr\FuncCall) {
            $strpos = $right;
        } elseif ($this->isFalseConst($right) && $left instanceof Node\Expr\FuncCall) {
            $strpos = $left;
        }
        if ($strpos === null || !$this->funcNameIs($strpos, 'strpos')) {
            return false;
        }
        $args = $strpos->getArgs();
        if (count($args) < 2) {
            return false;
        }
        if (!($args[0]->value instanceof Node\Expr\Variable) || $args[0]->value->name !== 'name') {
            return false;
        }
        return $args[1]->value instanceof Node\Scalar\String_ && $args[1]->value->value === '\\';
    }

    private function isFalseConst(Node $node): bool
    {
        return $node instanceof Node\Expr\ConstFetch
            && strtolower($node->name->toString()) === 'false';
    }

    private function isControllerNameRegexExpr(Node $expr): bool
    {
        if (!$expr instanceof Node\Scalar\String_) {
            return false;
        }
        $value = $expr->value;
        if ($this->isLooseAlwaysTrueRegex($value)) {
            return false;
        }
        $inner = $value;
        if (strlen($inner) >= 2 && $inner[0] === '/' && str_ends_with($inner, '/')) {
            $inner = substr($inner, 1, -1);
        }
        return $inner === self::PATCH_REGEX_INNER || $inner === '^[A-Za-z](\\w|\\.)*$';
    }

    private function isLooseAlwaysTrueRegex(string $value): bool
    {
        return str_contains($value, '^.*$') || $value === '/^.*$/' || $value === '.*';
    }

    private function funcNameIs(Node\Expr\FuncCall $call, string $name): bool
    {
        if ($call->name instanceof Node\Name) {
            return strtolower($call->name->getLast()) === strtolower($name);
        }
        return false;
    }

    /**
     * @param list<Node> $stmts
     */
    private function findMethod(array $stmts, string $fqcn, string $methodName): ?Node\Stmt\ClassMethod
    {
        $wanted = strtolower($fqcn);
        $methodWanted = strtolower($methodName);
        foreach ($this->classes($stmts) as [$ns, $class]) {
            $name = strtolower(ltrim(($ns !== '' ? $ns . '\\' : '') . ($class->name?->toString() ?? ''), '\\'));
            if ($name !== $wanted) {
                continue;
            }
            foreach ($class->getMethods() as $method) {
                if (strtolower($method->name->toString()) === $methodWanted) {
                    return $method;
                }
            }
        }
        return null;
    }

    /**
     * @param list<Node> $stmts
     * @return list<array{0: string, 1: Node\Stmt\Class_}>
     */
    private function classes(array $stmts): array
    {
        $out = [];
        foreach ($stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Namespace_) {
                $ns = $stmt->name !== null ? $stmt->name->toString() : '';
                foreach ($stmt->stmts as $inner) {
                    if ($inner instanceof Node\Stmt\Class_) {
                        $out[] = [$ns, $inner];
                    }
                }
            } elseif ($stmt instanceof Node\Stmt\Class_) {
                $out[] = ['', $stmt];
            }
        }
        return $out;
    }

    private function textHasExecutablePatchLiteral(string $code): bool
    {
        $stripped = $this->stripComments($code);
        return str_contains($stripped, self::PATCH_CALL_LITERAL);
    }

    private function textHasBackslashClassInjection(string $code): bool
    {
        $stripped = $this->stripComments($code);
        return str_contains($stripped, "false !== strpos(\$name, '\\\\')")
            || str_contains($stripped, "false !== strpos(\$name, \"\\\\\")")
            || (str_contains($stripped, "false !== strpos(\$name, '\\')") && str_contains($stripped, '$class = $name'));
    }

    private function textHasPublicInvokeAndBind(string $code): bool
    {
        $stripped = $this->stripComments($code);
        $public = str_contains($stripped, 'function invokeFunction') || str_contains($stripped, 'function invokeMethod');
        $bind = str_contains($stripped, '->param()') || str_contains($stripped, '->route()');
        return $public && $bind && str_contains($stripped, 'empty($vars)');
    }

    private function stripComments(string $code): string
    {
        $withoutBlock = preg_replace('~/\*.*?\*/~s', '', $code) ?? $code;
        return preg_replace('~^[ \t]*//.*$~m', '', $withoutBlock) ?? $withoutBlock;
    }

    /** @param list<Node>|null $ast */
    private function signatureLine(string $code, ?array $ast): int
    {
        $lines = preg_split("/\r\n|\n|\r/", $code) ?: [];
        foreach ($lines as $i => $line) {
            if (str_contains($line, 'preg_match') && str_contains($line, 'A-Za-z')) {
                return $i + 1;
            }
        }
        if ($ast !== null) {
            $method = $this->findMethod($ast, 'think\\App', 'invokeFunction')
                ?? $this->findMethod($ast, 'think\\App', 'module');
            if ($method !== null) {
                return max(1, (int) $method->getStartLine());
            }
        }
        return 1;
    }
}
