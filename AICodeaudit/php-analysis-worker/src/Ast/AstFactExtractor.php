<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Ast;

use AICodeaudit\PhpAnalysisWorker\Schema\FactsDocument;
use PhpParser\Error;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\Parser;
use PhpParser\ParserFactory;

final class AstFactExtractor
{
    private Parser $parser;

    public function __construct(private string $projectPath)
    {
        $factory = new ParserFactory();
        if (method_exists($factory, 'createForNewestSupportedVersion')) {
            $this->parser = $factory->createForNewestSupportedVersion();
        } else {
            $this->parser = $factory->create(ParserFactory::PREFER_PHP7);
        }
    }

    public function extractInto(string $file, FactsDocument $facts): void
    {
        $code = file_get_contents($file);
        $relative = $this->relativePath($file);
        if ($code === false) {
            $facts->addParseError($relative, 'Failed to read file');
            return;
        }
        try {
            $ast = $this->parser->parse($code);
            if ($ast === null) {
                return;
            }
            $traverser = new NodeTraverser();
            $traverser->addVisitor(new FactVisitor($relative, $facts));
            $traverser->traverse($ast);
        } catch (Error $e) {
            $facts->addParseError($relative, $e->getMessage(), $e->getStartLine());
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
}

final class FactVisitor extends NodeVisitorAbstract
{
    private string $namespace = '';

    /** @var list<string> */
    private array $classStack = [];

    /** @var list<string> */
    private array $callableStack = [];

    /** @var array<string, list<string>> */
    private array $classTraits = [];

    public function __construct(
        private string $file,
        private FactsDocument $facts
    ) {
    }

    public function enterNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Namespace_) {
            $this->namespace = $node->name ? $node->name->toString() : '';
            return null;
        }
        if ($node instanceof Node\Stmt\Class_) {
            $name = $node->name ? $node->name->toString() : 'anonymous@' . $node->getStartLine();
            $fqcn = $this->qualify($name);
            $this->classStack[] = $fqcn;
            $this->classTraits[$fqcn] = [];
            $this->facts->addSymbol([
                'kind' => 'class',
                'name' => $name,
                'fqcn' => $fqcn,
                'namespace' => $this->namespace,
                'parent' => $node->extends ? $node->extends->toString() : null,
                'interfaces' => array_map(static fn(Node\Name $name): string => $name->toString(), $node->implements),
                'traits' => [],
                'file' => $this->file,
                'startLine' => $node->getStartLine(),
                'endLine' => $node->getEndLine(),
            ]);
            return null;
        }
        if ($node instanceof Node\Stmt\TraitUse && $this->currentClass() !== null) {
            $className = $this->currentClass();
            foreach ($node->traits as $trait) {
                $this->classTraits[$className][] = $trait->toString();
            }
            return null;
        }
        if ($node instanceof Node\Stmt\Function_) {
            $name = $node->name->toString();
            $fqfn = $this->qualify($name);
            $this->callableStack[] = $fqfn;
            $this->facts->addSymbol([
                'kind' => 'function',
                'name' => $name,
                'fqcn' => $fqfn,
                'namespace' => $this->namespace,
                'params' => $this->params($node->params),
                'file' => $this->file,
                'startLine' => $node->getStartLine(),
                'endLine' => $node->getEndLine(),
            ]);
            return null;
        }
        if ($node instanceof Node\Stmt\ClassMethod) {
            $className = $this->currentClass() ?: 'file-scope';
            $method = $node->name->toString();
            $id = $className . '::' . $method;
            $this->callableStack[] = $id;
            $this->facts->addSymbol([
                'kind' => 'method',
                'name' => $method,
                'fqcn' => $id,
                'className' => $className,
                'visibility' => $this->visibility($node),
                'static' => $node->isStatic(),
                'params' => $this->params($node->params),
                'file' => $this->file,
                'startLine' => $node->getStartLine(),
                'endLine' => $node->getEndLine(),
            ]);
            return null;
        }
        if ($node instanceof Node\Expr\FuncCall) {
            $this->recordCall('function', $this->nodeName($node->name), $node->getArgs(), $node);
            return null;
        }
        if ($node instanceof Node\Expr\StaticCall) {
            $class = $this->nodeName($node->class);
            $method = $this->nodeName($node->name);
            $target = $class !== '' && $method !== '' ? $class . '::' . $method : '';
            $this->recordCall('static', $target, $node->getArgs(), $node);
            $this->recordRoute($node, $class, $method);
            return null;
        }
        if ($node instanceof Node\Expr\MethodCall) {
            $receiver = $this->nodeName($node->var);
            $method = $this->nodeName($node->name);
            $target = $receiver !== '' && $method !== '' ? $receiver . '->' . $method : $method;
            $this->recordCall('instance', $target, $node->getArgs(), $node);
            return null;
        }
        if ($node instanceof Node\Expr\Include_) {
            $this->recordCall('include', 'include', [], $node, [
                'targetExpr' => $this->exprText($node->expr),
            ]);
        }
        return null;
    }

    public function leaveNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Namespace_) {
            $this->namespace = '';
        } elseif ($node instanceof Node\Stmt\Class_) {
            array_pop($this->classStack);
        } elseif ($node instanceof Node\Stmt\Function_ || $node instanceof Node\Stmt\ClassMethod) {
            array_pop($this->callableStack);
        }
        return null;
    }

    /**
     * @param list<Node\Arg> $args
     * @param array<string, mixed> $extra
     */
    private function recordCall(string $kind, string $target, array $args, Node $node, array $extra = []): void
    {
        if ($target === '') {
            $target = '<dynamic>';
        }
        $row = [
            'from' => $this->currentCallable(),
            'to' => $target,
            'kind' => $kind,
            'file' => $this->file,
            'line' => $node->getStartLine(),
            'argCount' => count($args),
            'confidence' => str_contains($target, '<dynamic>') || str_contains($target, '$') ? 'LOW' : 'HIGH',
        ];
        $this->facts->addCall(array_merge($row, $extra));
    }

    private function recordRoute(Node\Expr\StaticCall $node, string $class, string $method): void
    {
        $classLower = strtolower(trim($class, '\\'));
        $methodLower = strtolower($method);
        if (!in_array($classLower, ['route', 'illuminate\\support\\facades\\route'], true)) {
            return;
        }
        if (!in_array($methodLower, ['get', 'post', 'put', 'patch', 'delete', 'any', 'match'], true)) {
            return;
        }
        $args = $node->getArgs();
        $uri = $this->argString($args[0] ?? null);
        $action = $this->routeAction($args[1] ?? null);
        $this->facts->addRoute([
            'framework' => 'LARAVEL',
            'httpMethod' => strtoupper($methodLower),
            'uri' => $uri,
            'action' => $action,
            'file' => $this->file,
            'line' => $node->getStartLine(),
        ]);
    }

    private function routeAction(?Node\Arg $arg): ?string
    {
        if ($arg === null) {
            return null;
        }
        $value = $arg->value;
        if ($value instanceof Node\Scalar\String_) {
            return $value->value;
        }
        if ($value instanceof Node\Expr\Array_ && count($value->items) >= 2) {
            $class = $value->items[0]?->value;
            $method = $value->items[1]?->value;
            $className = $class instanceof Node\Expr\ClassConstFetch
                ? $this->nodeName($class->class)
                : $this->exprText($class);
            $methodName = $method instanceof Node\Scalar\String_ ? $method->value : $this->exprText($method);
            return trim($className . '@' . $methodName, '@');
        }
        return $this->exprText($value);
    }

    private function argString(?Node\Arg $arg): ?string
    {
        if ($arg === null) {
            return null;
        }
        if ($arg->value instanceof Node\Scalar\String_) {
            return $arg->value->value;
        }
        return $this->exprText($arg->value);
    }

    private function currentClass(): ?string
    {
        return $this->classStack === [] ? null : $this->classStack[count($this->classStack) - 1];
    }

    private function currentCallable(): string
    {
        if ($this->callableStack !== []) {
            return $this->callableStack[count($this->callableStack) - 1];
        }
        return 'php:' . $this->file . '#file-scope';
    }

    private function qualify(string $name): string
    {
        $name = trim($name, '\\');
        if ($name === '') {
            return $name;
        }
        return $this->namespace !== '' ? $this->namespace . '\\' . $name : $name;
    }

    /**
     * @param list<Node\Param> $params
     * @return list<array<string, mixed>>
     */
    private function params(array $params): array
    {
        $result = [];
        foreach ($params as $index => $param) {
            $result[] = [
                'index' => $index,
                'name' => $this->nodeName($param->var),
                'type' => $param->type ? $this->nodeName($param->type) : null,
            ];
        }
        return $result;
    }

    private function visibility(Node\Stmt\ClassMethod $node): string
    {
        if ($node->isPrivate()) {
            return 'private';
        }
        if ($node->isProtected()) {
            return 'protected';
        }
        return 'public';
    }

    private function nodeName(mixed $node): string
    {
        if ($node instanceof Node\Name) {
            return $node->toString();
        }
        if ($node instanceof Node\Identifier || $node instanceof Node\VarLikeIdentifier) {
            return $node->toString();
        }
        if ($node instanceof Node\Expr\Variable) {
            return is_string($node->name) ? '$' . $node->name : '<dynamic>';
        }
        if ($node instanceof Node\Expr\PropertyFetch) {
            return $this->nodeName($node->var) . '->' . $this->nodeName($node->name);
        }
        if ($node instanceof Node\Expr\ClassConstFetch) {
            return $this->nodeName($node->class) . '::' . $this->nodeName($node->name);
        }
        return '';
    }

    private function exprText(?Node $node): ?string
    {
        if ($node === null) {
            return null;
        }
        if ($node instanceof Node\Scalar\String_) {
            return $node->value;
        }
        $name = $this->nodeName($node);
        return $name !== '' ? $name : $node->getType();
    }
}
