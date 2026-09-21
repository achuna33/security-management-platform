<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Inspect;

use PhpParser\Error;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\Parser;
use PhpParser\ParserFactory;

/**
 * 代码审计页交互式检视（worker-v2 inspect.* 能力，对齐 go-analysis-worker ast-dump 先例）：
 *
 *   ast         结构树 Tab —— php-parser AST 概览树（节点类型 + 关键属性 + 行号）
 *   syntaxTree  语法树 Tab —— 带子节点属性名/标量叶的具体语法树（ANTLR 风格呈现）
 *   callGraph   调用链路 Tab —— 单文件方法/函数调用图（文件内声明符号 + 文件内/外部调用边 + DOT）
 *   cpg         属性图 Tab —— 单文件代码属性图（File/Class/Method/CallSite/Control 节点 + CONTAINS/CALLS 边）
 *
 * 契约约定：
 *  - Server 读归档并把源码文本内联下发（entryName + sourceText），worker 不触碰制品路径，
 *    保持无状态（同 go ast-dump / symbol-at 的接缝）；
 *  - 源码语法错误以 200 + parseError=true 带内返回，不视为 HTTP 失败；
 *  - 输出设行数/边数上限，超限置 truncated=true。
 *
 * 实现要点（调用图/CPG 两遍法）：先以 FileSymbolIndexer 全量建声明索引，再收集调用，
 * 保证「先调用、后声明」的前向引用（如 $this->helper() 调用文件尾部方法）也能解析。
 */
final class InspectService
{
    /** 与 go-analysis-worker ast-dump 的 MaxSourceBytes 对齐（512 KiB）。 */
    public const MAX_SOURCE_BYTES = 512 * 1024;
    public const MAX_OUTPUT_LINES = 20000;
    public const MAX_CALL_EDGES = 500;
    public const MAX_EXTERNAL_NODES = 200;
    public const MAX_CPG_NODES = 2000;
    public const MAX_CPG_EDGES = 4000;

    private Parser $parser;

    public function __construct()
    {
        $factory = new ParserFactory();
        $this->parser = $factory->createForNewestSupportedVersion();
    }

    /** @return array<string, mixed> */
    public function astDump(string $entryName, string $sourceText): array
    {
        $parsed = $this->parseOrError($sourceText);
        if ($parsed['error'] !== null) {
            return $this->parseErrorBody($entryName, $parsed['error']);
        }
        $renderer = new AstTextRenderer(detailed: false);
        $text = $renderer->render($parsed['ast']);
        return [
            'entryName' => $entryName,
            'language' => 'php',
            'astText' => $text,
            'parser' => 'nikic/php-parser',
            'parseError' => false,
            'truncated' => $renderer->truncated,
        ];
    }

    /** @return array<string, mixed> */
    public function syntaxTree(string $entryName, string $sourceText): array
    {
        $parsed = $this->parseOrError($sourceText);
        if ($parsed['error'] !== null) {
            return $this->parseErrorBody($entryName, $parsed['error']);
        }
        $renderer = new AstTextRenderer(detailed: true);
        $text = $renderer->render($parsed['ast']);
        return [
            'entryName' => $entryName,
            'language' => 'php',
            'astText' => $text,
            'parser' => 'nikic/php-parser',
            'parseError' => false,
            'truncated' => $renderer->truncated,
        ];
    }

    /** @return array<string, mixed> */
    public function callGraph(string $entryName, string $sourceText): array
    {
        $parsed = $this->parseOrError($sourceText);
        if ($parsed['error'] !== null) {
            return $this->parseErrorBody($entryName, $parsed['error']);
        }
        $index = $this->buildSymbolIndex($parsed['ast']);
        $collector = new CallGraphCollector($entryName, $index);
        $traverser = new NodeTraverser();
        $traverser->addVisitor($collector);
        $traverser->traverse($parsed['ast']);

        return [
            'entryName' => $entryName,
            'language' => 'php',
            'nodes' => $collector->nodes,
            'edges' => $collector->edges,
            'dotText' => $collector->toDot(),
            'parseError' => false,
            'truncated' => $collector->truncated,
        ];
    }

    /** @return array<string, mixed> */
    public function cpg(string $entryName, string $sourceText): array
    {
        $parsed = $this->parseOrError($sourceText);
        if ($parsed['error'] !== null) {
            return $this->parseErrorBody($entryName, $parsed['error']);
        }
        $index = $this->buildSymbolIndex($parsed['ast']);
        $builder = new CpgBuilder($entryName, $index);
        $traverser = new NodeTraverser();
        $traverser->addVisitor($builder);
        $traverser->traverse($parsed['ast']);

        return [
            'entryName' => $entryName,
            'language' => 'php',
            'nodes' => $builder->nodes,
            'edges' => $builder->edges,
            'nodeCount' => count($builder->nodes),
            'edgeCount' => count($builder->edges),
            'parseError' => false,
            'truncated' => $builder->truncated,
        ];
    }

    /**
     * 第一遍：全量声明索引（函数/类/方法），供第二遍调用收集做前向引用解析。
     *
     * @param list<Node\Stmt> $ast
     */
    private function buildSymbolIndex(array $ast): FileSymbolIndex
    {
        $indexer = new FileSymbolIndexer();
        $traverser = new NodeTraverser();
        $traverser->addVisitor($indexer);
        $traverser->traverse($ast);
        return $indexer->index;
    }

    /** @return array{0: string|null, 1: array<string, mixed>} */
    private function parseOrError(string $sourceText): array
    {
        try {
            $ast = $this->parser->parse($sourceText);
            if ($ast === null) {
                return ['error' => '解析结果为空（源码为空或仅含空白）', 'ast' => []];
            }
            return ['error' => null, 'ast' => $ast];
        } catch (Error $e) {
            $line = $e->getStartLine() > 0 ? '（第 ' . $e->getStartLine() . ' 行起）' : '';
            return ['error' => $e->getMessage() . $line, 'ast' => []];
        }
    }

    /** @return array<string, mixed> */
    private function parseErrorBody(string $entryName, string $message): array
    {
        return [
            'entryName' => $entryName,
            'language' => 'php',
            // astText 保持可读文本：Server/前端按文本面板直接渲染，parseError=true 标注原因
            'astText' => '// PHP 解析失败: ' . $message,
            'parser' => 'nikic/php-parser',
            'parseError' => true,
            'truncated' => false,
        ];
    }
}

/**
 * AST → 缩进文本渲染。
 * compact 模式（结构树 Tab）：`节点类型 关键属性 (line N)`，仅递归子节点；
 * detailed 模式（语法树 Tab）：`├─ 属性名: 子节点/标量` 的具体树，含标量叶。
 */
final class AstTextRenderer
{
    public bool $truncated = false;
    private int $lines = 0;

    public function __construct(private bool $detailed)
    {
    }

    /** @param list<Node\Stmt> $ast */
    public function render(array $ast): string
    {
        $out = [];
        $this->walk($ast, '', $out);
        return implode("\n", $out);
    }

    /**
     * @param list<Node|string|int|float|bool|null|list<mixed>> $items
     * @param list<string> $out
     */
    private function walk(array $items, string $indent, array &$out): void
    {
        foreach ($items as $item) {
            if ($item instanceof Node) {
                $this->renderNode($item, $indent, $out);
            }
        }
    }

    /** @param list<string> $out */
    private function renderNode(Node $node, string $indent, array &$out): void
    {
        if ($this->lines >= InspectService::MAX_OUTPUT_LINES) {
            $this->truncated = true;
            return;
        }
        $line = $node->getStartLine();
        $lineSuffix = $line > 0 ? ' (line ' . $line . ')' : '';
        if ($this->detailed) {
            $out[] = $indent . $node->getType() . $lineSuffix;
            $this->lines++;
            $this->renderSubNodes($node, $indent . '  ', $out);
            return;
        }
        $summary = NodeSummarizer::summarize($node);
        $out[] = $indent . $node->getType() . ($summary !== '' ? ' ' . $summary : '') . $lineSuffix;
        $this->lines++;
        foreach ($node->getSubNodeNames() as $name) {
            $value = $node->{$name};
            if ($value instanceof Node) {
                $this->renderNode($value, $indent . '  ', $out);
            } elseif (is_array($value)) {
                $this->walk($value, $indent . '  ', $out);
            }
        }
    }

    /** @param list<string> $out */
    private function renderSubNodes(Node $node, string $indent, array &$out): void
    {
        $subNames = $node->getSubNodeNames();
        $last = count($subNames) - 1;
        foreach ($subNames as $index => $name) {
            $value = $node->{$name};
            $branch = $index === $last ? '└─ ' : '├─ ';
            $label = $name . ': ';
            if ($value instanceof Node) {
                $out[] = $indent . $branch . $label . $value->getType();
                $this->lines++;
                $this->renderSubNodes($value, $indent . ($index === $last ? '   ' : '│  ') . '  ', $out);
            } elseif (is_array($value)) {
                $out[] = $indent . $branch . $label . 'array(' . count($value) . ')';
                $this->lines++;
                $childIndent = $indent . ($index === $last ? '   ' : '│  ') . '  ';
                foreach ($value as $child) {
                    if ($child instanceof Node) {
                        $this->renderNodeDetailed($child, $childIndent, $out);
                    }
                }
            } else {
                $out[] = $indent . $branch . $label . NodeSummarizer::scalar($value);
                $this->lines++;
            }
        }
    }

    /** @param list<string> $out */
    private function renderNodeDetailed(Node $node, string $indent, array &$out): void
    {
        if ($this->lines >= InspectService::MAX_OUTPUT_LINES) {
            $this->truncated = true;
            return;
        }
        $line = $node->getStartLine();
        $out[] = $indent . $node->getType() . ($line > 0 ? ' (line ' . $line . ')' : '');
        $this->lines++;
        $this->renderSubNodes($node, $indent . '  ', $out);
    }
}

/** 节点关键属性摘要（compact 树用；详细树的标量叶复用 scalar()）。 */
final class NodeSummarizer
{
    public static function summarize(Node $node): string
    {
        if ($node instanceof Node\Stmt\Namespace_) {
            return 'name=' . ($node->name !== null ? $node->name->toString() : '(global)');
        }
        if ($node instanceof Node\Stmt\Use_) {
            $uses = [];
            foreach ($node->uses as $use) {
                $uses[] = $use->name->toString();
            }
            return 'uses=' . implode(', ', $uses);
        }
        if ($node instanceof Node\Stmt\ClassLike) {
            $kind = $node instanceof Node\Stmt\Class_ ? 'class'
                : ($node instanceof Node\Stmt\Interface_ ? 'interface'
                : ($node instanceof Node\Stmt\Trait_ ? 'trait' : 'enum'));
            $name = $node->name !== null ? $node->name->toString() : '(anonymous)';
            return $kind . ' ' . $name;
        }
        if ($node instanceof Node\Stmt\ClassMethod || $node instanceof Node\Stmt\Function_) {
            $visibility = 'public';
            if (method_exists($node, 'isPrivate') && $node->isPrivate()) {
                $visibility = 'private';
            } elseif (method_exists($node, 'isProtected') && $node->isProtected()) {
                $visibility = 'protected';
            }
            $static = method_exists($node, 'isStatic') && $node->isStatic() ? ' static' : '';
            return 'name=' . $node->name->toString() . ' visibility=' . $visibility . $static;
        }
        if ($node instanceof Node\Expr\FuncCall) {
            return 'call=' . self::callName($node->name);
        }
        if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            return 'method=' . self::memberName($node->name) . ' on=' . self::receiverText($node->var);
        }
        if ($node instanceof Node\Expr\StaticCall) {
            return 'call=' . self::memberName($node->class) . '::' . self::memberName($node->name);
        }
        if ($node instanceof Node\Expr\New_) {
            return 'new=' . self::memberName($node->class);
        }
        if ($node instanceof Node\Expr\Variable) {
            return is_string($node->name) ? '$' . $node->name : '$(dynamic)';
        }
        if ($node instanceof Node\Scalar\String_) {
            return 'value=' . self::shortQuoted($node->value);
        }
        if ($node instanceof Node\Scalar\Int_ || $node instanceof Node\Scalar\Float_) {
            return 'value=' . $node->value;
        }
        if ($node instanceof Node\Identifier) {
            return $node->toString();
        }
        if ($node instanceof Node\Name) {
            return $node->toString();
        }
        return '';
    }

    /** @param mixed $value */
    public static function scalar($value): string
    {
        if ($value === null) {
            return 'null';
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if (is_int($value) || is_float($value)) {
            return (string) $value;
        }
        if (is_string($value)) {
            return self::shortQuoted($value);
        }
        return '(' . gettype($value) . ')';
    }

    public static function shortQuoted(string $value): string
    {
        if (mb_strlen($value) > 40) {
            $value = mb_substr($value, 0, 40) . '…';
        }
        return '"' . str_replace(["\\", "\n", "\r", "\t"], ['\\\\', '\n', '\r', '\t'], $value) . '"';
    }

    /** @param Node\Name|Node\Expr $name */
    public static function callName($name): string
    {
        if ($name instanceof Node\Name) {
            return $name->toString();
        }
        return '(dynamic)';
    }

    /** @param Node\Identifier|Node\Expr|Node\Name $name */
    public static function memberName($name): string
    {
        if ($name instanceof Node\Identifier || $name instanceof Node\Name) {
            return $name->toString();
        }
        return '(dynamic)';
    }

    public static function receiverText(Node\Expr $expr): string
    {
        if ($expr instanceof Node\Expr\Variable && is_string($expr->name)) {
            return '$' . $expr->name;
        }
        if ($expr instanceof Node\Expr\MethodCall && ($expr->name instanceof Node\Identifier)) {
            return self::receiverText($expr->var) . '->' . $expr->name->toString() . '()';
        }
        if ($expr instanceof Node\Expr\PropertyFetch && ($expr->name instanceof Node\Identifier)) {
            return self::receiverText($expr->var) . '->' . $expr->name->toString();
        }
        return '(expr)';
    }
}

/**
 * 第一遍声明索引：
 *  - fnByFqn[lower(fqn)]   函数节点 id（id='fn:'.lower(短名)，短名保持与旧输出一致）
 *  - mByFqn[lower(classFqn::method)] 方法节点 id（id='m:'.lower(classFqn::method)）
 *  - resolveMap[解析键]    调用解析（短名 / fqn / class::method 多键 → id，先注册优先）
 */
final class FileSymbolIndex
{
    /** @var array<string, string> */
    public array $fnByFqn = [];
    /** @var array<string, string> */
    public array $mByFqn = [];
    /** @var array<string, string> */
    public array $resolveMap = [];
}

final class FileSymbolIndexer extends NodeVisitorAbstract
{
    public FileSymbolIndex $index;
    private string $namespace = '';
    /** @var list<string> classFqn 栈 */
    private array $classStack = [];

    public function __construct()
    {
        $this->index = new FileSymbolIndex();
    }

    public function enterNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Namespace_) {
            $this->namespace = $node->name !== null ? $node->name->toString() : '';
            return null;
        }
        if ($node instanceof Node\Stmt\ClassLike) {
            $this->classStack[] = self::classFqn($node, $this->namespace);
            return null;
        }
        if ($node instanceof Node\Stmt\Function_) {
            $short = $node->name->toString();
            $fqn = ($this->namespace !== '' ? $this->namespace . '\\' : '') . $short;
            $id = 'fn:' . strtolower($short);
            $this->index->fnByFqn[strtolower($fqn)] = $id;
            $this->register(strtolower($short), $id);
            $this->register(strtolower($fqn), $id);
            return null;
        }
        if ($node instanceof Node\Stmt\ClassMethod) {
            $classFqn = $this->classStack === []
                ? 'anonymous'
                : $this->classStack[count($this->classStack) - 1];
            $method = $node->name->toString();
            $shortClass = self::shortClassOf($classFqn);
            $id = 'm:' . strtolower($classFqn . '::' . $method);
            $this->index->mByFqn[strtolower($classFqn . '::' . $method)] = $id;
            $this->register(strtolower($classFqn . '::' . $method), $id);
            $this->register(strtolower($shortClass . '::' . $method), $id);
            $this->register(strtolower($method), $id);
            return null;
        }
        return null;
    }

    public function leaveNode(Node $node)
    {
        if ($node instanceof Node\Stmt\ClassLike) {
            array_pop($this->classStack);
        }
        return null;
    }

    private function register(string $key, string $id): void
    {
        if ($key === '' || isset($this->index->resolveMap[$key])) {
            return;
        }
        $this->index->resolveMap[$key] = $id;
    }

    public static function classFqn(Node\Stmt\ClassLike $node, string $namespace): string
    {
        $short = $node->name !== null ? $node->name->toString() : 'anonymous@' . $node->getStartLine();
        return $namespace !== '' ? $namespace . '\\' . $short : $short;
    }

    public static function shortClassOf(string $classFqn): string
    {
        $pos = strrpos($classFqn, '\\');
        return $pos === false ? $classFqn : substr($classFqn, $pos + 1);
    }
}

/**
 * 第二遍：单文件调用图收集。文件内声明符号为节点（id 复用 FileSymbolIndex），
 * 调用表达式为边：文件内目标直连声明节点；未解析目标聚合为 external 节点（虚线 DOT）。
 */
final class CallGraphCollector extends NodeVisitorAbstract
{
    /** @var array<string, mixed> */
    public array $nodes = [];
    /** @var list<array<string, mixed>> */
    public array $edges = [];
    public bool $truncated = false;

    /** @var list<string> classFqn 栈（命名与 FileSymbolIndexer 一致） */
    private array $classStack = [];
    private string $namespace = '';
    /** @var list<string> 当前 callable 节点 id 栈（含顶层 'top'） */
    private array $callerStack = ['top'];
    /** @var array<string, bool> edge 去重 */
    private array $edgeSeen = [];
    /** @var array<string, string> external 节点名 => id */
    private array $externalIds = [];
    private int $closureSeq = 0;
    private string $fileBase;

    public function __construct(string $entryName, private FileSymbolIndex $index)
    {
        $this->fileBase = $entryName !== '' ? basename($entryName) : 'source.php';
        $this->nodes[] = [
            'id' => 'top',
            'name' => $this->fileBase . '（顶层代码）',
            'kind' => 'top-level',
            'line' => 1,
        ];
    }

    public function enterNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Namespace_) {
            $this->namespace = $node->name !== null ? $node->name->toString() : '';
            return null;
        }
        if ($node instanceof Node\Stmt\ClassLike) {
            $this->classStack[] = FileSymbolIndexer::classFqn($node, $this->namespace);
            return null;
        }
        if ($node instanceof Node\Stmt\Function_) {
            $fqn = ($this->namespace !== '' ? $this->namespace . '\\' : '') . $node->name->toString();
            $id = $this->index->fnByFqn[strtolower($fqn)] ?? ('fn:' . strtolower($node->name->toString()));
            $this->addCallableNode($id, $node->name->toString(), 'function', null, $node->getStartLine());
            $this->callerStack[] = $id;
            return null;
        }
        if ($node instanceof Node\Stmt\ClassMethod) {
            $classFqn = $this->classStack === []
                ? 'anonymous'
                : $this->classStack[count($this->classStack) - 1];
            $method = $node->name->toString();
            $id = $this->index->mByFqn[strtolower($classFqn . '::' . $method)]
                ?? ('m:' . strtolower($classFqn . '::' . $method));
            $this->addCallableNode($id, $method, 'method', $classFqn, $node->getStartLine());
            $this->callerStack[] = $id;
            return null;
        }
        if ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFn) {
            $this->closureSeq++;
            $id = 'closure:' . $this->closureSeq;
            $this->addCallableNode($id, 'Closure#' . $this->closureSeq, 'closure', $this->currentClass(), $node->getStartLine());
            $this->callerStack[] = $id;
            return null;
        }
        $this->collectCall($node);
        return null;
    }

    public function leaveNode(Node $node)
    {
        if ($node instanceof Node\Stmt\ClassLike) {
            array_pop($this->classStack);
            return null;
        }
        if ($node instanceof Node\Stmt\Function_
            || $node instanceof Node\Stmt\ClassMethod
            || $node instanceof Node\Expr\Closure
            || $node instanceof Node\Expr\ArrowFn) {
            array_pop($this->callerStack);
            return null;
        }
        return null;
    }

    private function collectCall(Node $node): void
    {
        $target = null;
        $display = null;
        $kind = 'function';
        if ($node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name) {
            $name = $node->name->toString();
            $lower = strtolower($name);
            $target = $this->index->resolveMap[$lower]
                ?? $this->index->resolveMap[strtolower(($this->namespace !== '' ? $this->namespace . '\\' : '') . $name)]
                ?? null;
            $display = $name . '()';
        } elseif ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            if (!$node->name instanceof Node\Identifier) {
                return;
            }
            $method = $node->name->toString();
            $classFqn = $this->currentClass();
            // $this->x() 在类内：解析到本文件声明的方法（前向引用由索引保证可解析）
            $target = null;
            if ($classFqn !== null && $node->var instanceof Node\Expr\Variable && $node->var->name === 'this') {
                $target = $this->index->resolveMap[strtolower($classFqn . '::' . $method)] ?? null;
            }
            $display = '->' . $method . '()';
            $kind = 'method';
        } elseif ($node instanceof Node\Expr\StaticCall && $node->name instanceof Node\Identifier) {
            $method = $node->name->toString();
            $class = NodeSummarizer::memberName($node->class);
            $self = $this->currentClass();
            $lookupClass = in_array(strtolower($class), ['self', 'static', 'parent'], true) && $self !== null
                ? $self
                : $class;
            $target = $this->index->resolveMap[strtolower($lookupClass . '::' . $method)] ?? null;
            $display = $class . '::' . $method . '()';
            $kind = 'method';
        } elseif ($node instanceof Node\Expr\New_ && $node->class instanceof Node\Name) {
            $class = $node->class->toString();
            $self = $this->currentClass();
            $lookupClass = in_array(strtolower($class), ['self', 'static', 'parent'], true) && $self !== null
                ? $self
                : $class;
            $target = $this->index->resolveMap[strtolower($lookupClass . '::__construct')] ?? null;
            $display = 'new ' . $class;
            $kind = 'method';
        } else {
            return;
        }

        if ($target === null) {
            $key = strtolower($display ?? '');
            if (!isset($this->externalIds[$key])) {
                if (count($this->externalIds) >= InspectService::MAX_EXTERNAL_NODES) {
                    $this->truncated = true;
                    return;
                }
                $extId = 'ext:' . (string) count($this->externalIds);
                $this->externalIds[$key] = $extId;
                $this->nodes[] = [
                    'id' => $extId,
                    'name' => $display,
                    'kind' => 'external-' . $kind,
                    'line' => $node->getStartLine(),
                    'external' => true,
                ];
            }
            $target = $this->externalIds[$key];
        }
        $this->addEdge(end($this->callerStack), $target, $node->getStartLine());
    }

    /** @param array<string, mixed> $node */
    private function addCallableNode(string $id, string $name, string $kind, ?string $className, int $line): void
    {
        $row = [
            'id' => $id,
            'name' => $name,
            'kind' => $kind,
            'line' => $line,
        ];
        if ($className !== null) {
            $row['className'] = $className;
        }
        $this->nodes[] = $row;
    }

    private function addEdge(string $from, string $to, int $line): void
    {
        if (count($this->edges) >= InspectService::MAX_CALL_EDGES) {
            $this->truncated = true;
            return;
        }
        $key = $from . '>' . $to . '@' . $line;
        if (isset($this->edgeSeen[$key])) {
            return;
        }
        $this->edgeSeen[$key] = true;
        $this->edges[] = ['from' => $from, 'to' => $to, 'line' => $line];
    }

    private function currentClass(): ?string
    {
        if ($this->classStack === []) {
            return null;
        }
        return $this->classStack[count($this->classStack) - 1];
    }

    public function toDot(): string
    {
        $lines = ['digraph "' . $this->fileBase . '" {', '  node [shape=box, fontname="Helvetica"];'];
        foreach ($this->nodes as $node) {
            $attrs = 'label="' . str_replace('"', '\\"', (string) $node['name']) . '"';
            if (!empty($node['external'])) {
                $attrs .= ', style=dashed';
            }
            $lines[] = '  "' . $node['id'] . '" [' . $attrs . '];';
        }
        foreach ($this->edges as $edge) {
            $lines[] = '  "' . $edge['from'] . '" -> "' . $edge['to'] . '";';
        }
        $lines[] = '}';
        return implode("\n", $lines);
    }
}

/**
 * 第二遍：单文件代码属性图（CPG）。
 * File/Class/Method|Function/CallSite/Control 节点 + CONTAINS/CALLS 边；
 * 方法/函数节点 id 复用 FileSymbolIndex（与调用图 Tab 同 id 体系），
 * CALLS 边经索引解析（前向引用可解析），未解析调用点不带 CALLS 边。
 */
final class CpgBuilder extends NodeVisitorAbstract
{
    /** @var array<string, mixed> */
    public array $nodes = [];
    /** @var list<array<string, mixed>> */
    public array $edges = [];
    public bool $truncated = false;

    private string $fileId = 'file';
    /** @var list<string> 节点 id 栈：file → class → callable/control */
    private array $ownerStack = [];
    private string $namespace = '';
    private string $fileBase;
    private int $callSeq = 0;
    private int $ctrlSeq = 0;

    public function __construct(string $entryName, private FileSymbolIndex $index)
    {
        $this->fileBase = $entryName !== '' ? basename($entryName) : 'source.php';
        $this->ownerStack = [$this->fileId];
        $this->nodes[] = [
            'id' => $this->fileId,
            'type' => 'File',
            'name' => $this->fileBase,
            'line' => 1,
        ];
    }

    public function enterNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Namespace_) {
            $this->namespace = $node->name !== null ? $node->name->toString() : '';
            return null;
        }
        if ($node instanceof Node\Stmt\ClassLike) {
            $fqn = FileSymbolIndexer::classFqn($node, $this->namespace);
            $id = 'class:' . strtolower($fqn);
            $this->addNode([
                'id' => $id,
                'type' => 'Class',
                'name' => $fqn,
                'line' => $node->getStartLine(),
            ]);
            $this->addEdge($this->fileId, $id, 'CONTAINS');
            $this->ownerStack[] = $id;
            return null;
        }
        $ownerId = (string) end($this->ownerStack);
        if ($node instanceof Node\Stmt\Function_) {
            $fqn = ($this->namespace !== '' ? $this->namespace . '\\' : '') . $node->name->toString();
            $id = $this->index->fnByFqn[strtolower($fqn)] ?? ('fn:' . strtolower($node->name->toString()));
            $this->addNode([
                'id' => $id,
                'type' => 'Method',
                'name' => $fqn,
                'line' => $node->getStartLine(),
            ]);
            $this->addEdge($ownerId, $id, 'CONTAINS');
            $this->ownerStack[] = $id;
            return null;
        }
        if ($node instanceof Node\Stmt\ClassMethod) {
            $classId = $ownerId;
            $classNode = $this->findNode($classId);
            $className = $classNode !== null ? (string) $classNode['name'] : 'anonymous';
            $id = $this->index->mByFqn[strtolower($className . '::' . $node->name->toString())]
                ?? ('m:' . strtolower($className . '::' . $node->name->toString()));
            $this->addNode([
                'id' => $id,
                'type' => 'Method',
                'name' => $node->name->toString(),
                'className' => $className,
                'line' => $node->getStartLine(),
            ]);
            $this->addEdge($classId, $id, 'CONTAINS');
            $this->ownerStack[] = $id;
            return null;
        }
        if ($node instanceof Node\Stmt\If_
            || $node instanceof Node\Stmt\For_
            || $node instanceof Node\Stmt\Foreach_
            || $node instanceof Node\Stmt\While_
            || $node instanceof Node\Stmt\DoWhile
            || $node instanceof Node\Stmt\Switch_
            || $node instanceof Node\Stmt\TryCatch) {
            $this->ctrlSeq++;
            $id = 'ctrl:' . $this->ctrlSeq;
            $this->addNode([
                'id' => $id,
                'type' => 'Control',
                'name' => strtolower($node->getType()),
                'line' => $node->getStartLine(),
            ]);
            $this->addEdge($ownerId, $id, 'CONTAINS');
            $this->ownerStack[] = $id;
            return null;
        }
        $this->addCallSite($node, $ownerId);
        return null;
    }

    public function leaveNode(Node $node)
    {
        if ($node instanceof Node\Stmt\ClassLike
            || $node instanceof Node\Stmt\Function_
            || $node instanceof Node\Stmt\ClassMethod
            || $node instanceof Node\Stmt\If_
            || $node instanceof Node\Stmt\For_
            || $node instanceof Node\Stmt\Foreach_
            || $node instanceof Node\Stmt\While_
            || $node instanceof Node\Stmt\DoWhile
            || $node instanceof Node\Stmt\Switch_
            || $node instanceof Node\Stmt\TryCatch) {
            array_pop($this->ownerStack);
        }
        return null;
    }

    private function addCallSite(Node $node, string $ownerId): void
    {
        $resolveKey = null;
        if ($node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name) {
            $name = $node->name->toString();
            $display = $name . '()';
            $resolveKey = strtolower($name);
            if (!isset($this->index->resolveMap[$resolveKey])) {
                $fqn = strtolower(($this->namespace !== '' ? $this->namespace . '\\' : '') . $name);
                if (isset($this->index->resolveMap[$fqn])) {
                    $resolveKey = $fqn;
                }
            }
        } elseif ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            if (!$node->name instanceof Node\Identifier) {
                return;
            }
            $display = '->' . $node->name->toString() . '()';
        } elseif ($node instanceof Node\Expr\StaticCall && $node->name instanceof Node\Identifier) {
            $display = NodeSummarizer::memberName($node->class) . '::' . $node->name->toString() . '()';
        } elseif ($node instanceof Node\Expr\New_ && $node->class instanceof Node\Name) {
            $display = 'new ' . $node->class->toString();
        } else {
            return;
        }

        $this->callSeq++;
        $id = 'call:' . $this->callSeq;
        $row = [
            'id' => $id,
            'type' => 'CallSite',
            'name' => $display,
            'line' => $node->getStartLine(),
        ];
        $ownerNode = $this->findNode($ownerId);
        if ($ownerNode !== null && isset($ownerNode['className'])) {
            $row['className'] = (string) $ownerNode['className'];
        }
        $this->addNode($row);
        $this->addEdge($ownerId, $id, 'CONTAINS');
        if ($resolveKey !== null && isset($this->index->resolveMap[$resolveKey])) {
            $this->addEdge($id, $this->index->resolveMap[$resolveKey], 'CALLS');
        }
    }

    /** @param array<string, mixed> $node */
    private function addNode(array $node): void
    {
        if (count($this->nodes) >= InspectService::MAX_CPG_NODES) {
            $this->truncated = true;
            return;
        }
        $this->nodes[] = $node;
    }

    private function addEdge(string $sourceId, string $targetId, string $type): void
    {
        if (count($this->edges) >= InspectService::MAX_CPG_EDGES) {
            $this->truncated = true;
            return;
        }
        $this->edges[] = [
            'type' => $type,
            'sourceId' => $sourceId,
            'targetId' => $targetId,
        ];
    }

    /** @return array<string, mixed>|null */
    private function findNode(string $id): ?array
    {
        foreach ($this->nodes as $node) {
            if ($node['id'] === $id) {
                return $node;
            }
        }
        return null;
    }
}
