<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Ast;

use AICodeaudit\PhpAnalysisWorker\Schema\FactsDocument;
use PhpParser\Error;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\Parser;

final class AstFactExtractor
{
    private Parser $parser;

    public function __construct(private string $projectPath)
    {
        $this->parser = CompatiblePhpParser::create();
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
            $this->extractAstInto($relative, $ast, $facts, $code);
        } catch (Error $e) {
            $facts->addParseError($relative, $e->getMessage(), $e->getStartLine());
        }
    }

    /**
     * 遍历预解析 AST（§13 性能：管线单次解析后 extractor/污点引擎共享，消除双重 parse）。
     *
     * @param list<Node\Stmt> $ast
     */
    public function extractAstInto(string $relative, array $ast, FactsDocument $facts, ?string $source = null): void
    {
        $traverser = new NodeTraverser();
        $traverser->addVisitor(new FactVisitor($relative, $facts, $this->projectPath, $source));
        $traverser->traverse($ast);
    }

    public function relativePath(string $file): string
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

    /** @var array<string, string> use 别名小写 => FQCN */
    private array $useMap = [];

    /** @var array<string, string> use function 别名小写 => FQFN */
    private array $useFunctionMap = [];

    /** @var list<array<string, mixed>> 待落档的类符号（trait 列表在 leaveNode 补齐后写入） */
    private array $classSymbolStack = [];

    /** @var array<string, string> 当前 callable 作用域：'$var'（小写）=> 类型提示 FQCN（new/参数类型） */
    private array $varTypes = [];

    /** @var array<string, string> 当前 callable 作用域：'$var'（小写）=> 字符串字面量赋值（动态名解析） */
    private array $stringLiterals = [];

    /** @var array<string, string> 类属性类型表：'fqcn\prop'（小写）=> FQCN（构造注入 $this->x = new X） */
    private array $classPropTypes = [];

    /**
     * 当前作用域：'$var'（小写）=> 赋值来源调用（返回类型推断用，图侧二段解析）。
     * target 形态：'FQCN::method'（static/实例已知接收类型）/ '->method'（动态接收）/ 函数 fqcn。
     * @var array<string, array{target: string, receiverType: ?string}>
     */
    private array $varReturnOf = [];

    /** @var list<array{varTypes: array<string, string>, literals: array<string, string>, returnOf: array<string, array{target: string, receiverType: ?string}>}> 作用域栈 */
    private array $scopeStack = [];

    public function __construct(
        private string $file,
        private FactsDocument $facts,
        private string $projectPath,
        private ?string $source = null
    ) {
    }

    private function methodBoundary(Node $node, string $name, string $qualifiedName): ?array
    {
        $version = \Composer\InstalledVersions::getPrettyVersion('nikic/php-parser');
        if ($this->source === null || $node->getStartFilePos() < 0 || $node->getEndFilePos() < 0 || $version === null) {
            return null;
        }
        return [
            'contractVersion' => 2, 'file' => $this->file, 'methodName' => $name,
            'qualifiedName' => $qualifiedName, 'sourceSha256' => hash('sha256', $this->source),
            'byteStart' => $node->getStartFilePos(), 'byteEndExclusive' => $node->getEndFilePos() + 1,
            'parser' => 'nikic/php-parser', 'parserVersion' => $version, 'parseStatus' => 'PARSED',
            'bodyState' => $node instanceof Node\Stmt\ClassMethod && $node->stmts === null ? 'SIGNATURE_ONLY' : 'BODY_PRESENT',
        ];
    }

    public function enterNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Namespace_) {
            $this->useMap = [];
            $this->useFunctionMap = [];
            $this->namespace = $node->name ? $node->name->toString() : '';
            return null;
        }
        if ($node instanceof Node\Stmt\Use_) {
            foreach ($node->uses as $use) {
                $alias = strtolower($use->getAlias()->toString());
                $fqcn = $use->name->toString();
                if ($node->type === Node\Stmt\Use_::TYPE_FUNCTION) {
                    $this->useFunctionMap[$alias] = $fqcn;
                } else {
                    $this->useMap[$alias] = $fqcn;
                }
            }
            return null;
        }
        if ($node instanceof Node\Stmt\GroupUse) {
            $prefix = $node->prefix->toString();
            foreach ($node->uses as $use) {
                $alias = strtolower($use->getAlias()->toString());
                $fqcn = $prefix . '\\' . $use->name->toString();
                if ($node->type === Node\Stmt\Use_::TYPE_FUNCTION) {
                    $this->useFunctionMap[$alias] = $fqcn;
                } else {
                    $this->useMap[$alias] = $fqcn;
                }
            }
            return null;
        }
        if ($node instanceof Node\Stmt\Class_) {
            $name = $node->name ? $node->name->toString() : 'anonymous@' . $node->getStartLine();
            $fqcn = $this->qualify($name);
            $this->classStack[] = $fqcn;
            $this->classTraits[$fqcn] = [];
            // 类级 docblock @property（IDE helper 形态）：属性类型登记（原生类型不可用时主要来源）
            $this->registerDocblockProperties($node, $fqcn);
            // trait 列表在 Class_ leave 时才完整：符号延迟到 leaveNode 落档
            $this->classSymbolStack[] = [
                'kind' => 'class',
                'name' => $name,
                'fqcn' => $fqcn,
                'namespace' => $this->namespace,
                'parent' => $node->extends ? $this->qualifyName($node->extends) : null,
                'interfaces' => array_map(fn(Node\Name $name): string => $this->qualifyName($name), $node->implements),
                'abstract' => $node->isAbstract(),
                'isInterface' => false,
                'traits' => [],
                'file' => $this->file,
                'startLine' => $node->getStartLine(),
                'endLine' => $node->getEndLine(),
            ];
            return null;
        }
        if ($node instanceof Node\Stmt\Trait_) {
            // trait 声明按类栈处理，其方法归属 trait FQCN（供 SymbolIndexer 合并进使用类）
            $name = $node->name ? $node->name->toString() : 'anonymous-trait@' . $node->getStartLine();
            $this->classStack[] = $this->qualify($name);
            return null;
        }
        if ($node instanceof Node\Stmt\Enum_) {
            // TODO-065 批次 C（ADR-3）：enum 按类栈处理——kind='class' + isEnum
            // （消费方零分支）；parent=null（enum 无 extends）；interfaces 只登记
            // 显式 implements，隐式 UnitEnum/JsonSerializable 不入 implementorsOf
            // 倒排（防多态解析指向不存在符号）。trait 列表延迟到 leaveNode 落档。
            $name = $node->name ? $node->name->toString() : 'anonymous-enum@' . $node->getStartLine();
            $fqcn = $this->qualify($name);
            $this->classStack[] = $fqcn;
            $this->classTraits[$fqcn] = [];
            $this->classSymbolStack[] = [
                'kind' => 'class',
                'name' => $name,
                'fqcn' => $fqcn,
                'namespace' => $this->namespace,
                'parent' => null,
                'interfaces' => array_map(fn(Node\Name $n): string => $this->qualifyName($n), $node->implements),
                'abstract' => false,
                'isInterface' => false,
                'isEnum' => true,
                'traits' => [],
                'file' => $this->file,
                'startLine' => $node->getStartLine(),
                'endLine' => $node->getEndLine(),
            ];
            return null;
        }
        if ($node instanceof Node\Stmt\Interface_) {
            // M-P1：接口符号入档（isInterface=true；extends 父接口并入 interfaces 语义）
            $name = $node->name ? $node->name->toString() : 'anonymous-iface@' . $node->getStartLine();
            $fqcn = $this->qualify($name);
            $this->classStack[] = $fqcn;
            $this->classSymbolStack[] = [
                'kind' => 'class',
                'name' => $name,
                'fqcn' => $fqcn,
                'namespace' => $this->namespace,
                'parent' => null,
                'interfaces' => array_map(fn(Node\Name $n): string => $this->qualifyName($n), $node->extends),
                'abstract' => true,
                'isInterface' => true,
                'traits' => [],
                'file' => $this->file,
                'startLine' => $node->getStartLine(),
                'endLine' => $node->getEndLine(),
            ];
            return null;
        }
        if ($node instanceof Node\Stmt\TraitUse && $this->currentClass() !== null) {
            $className = $this->currentClass();
            $symbolIndex = count($this->classSymbolStack) - 1;
            foreach ($node->traits as $trait) {
                $traitName = $this->qualifyName($trait);
                $this->classTraits[$className][] = $traitName;
                if ($symbolIndex >= 0) {
                    $this->classSymbolStack[$symbolIndex]['traits'][] = $traitName;
                }
            }
            return null;
        }
        if ($node instanceof Node\Stmt\Property) {
            // 属性声明类型（P1）：docblock @var/@phpstan-var 优先（原生 object/mixed/数组等
            // 泛型形态拿不到真实类），原生 Name 类型兜底。登记 classPropTypes 供
            // $this->prop->method() 接收类型解析（receiverTypeHint 消费）。
            $class = $this->currentClass();
            if ($class !== null) {
                $docType = $this->docblockPropertyType($node->getDocComment());
                $nativeTypeName = $node->type instanceof Node\NullableType ? $node->type->type : $node->type;
                $nativeType = $nativeTypeName instanceof Node\Name
                    && !$nativeTypeName->isSpecialClassName()
                    ? $this->qualifyName($nativeTypeName)
                    : null;
                $type = $docType ?? $nativeType;
                if ($type !== null) {
                    foreach ($node->props as $prop) {
                        if ($prop instanceof Node\PropertyItem || $prop instanceof Node\Stmt\PropertyProperty) {
                            $this->classPropTypes[strtolower($class) . '\\' . strtolower($prop->name->toString())] = $type;
                        }
                    }
                }
            }
            return null;
        }
        if ($node instanceof Node\Stmt\Function_) {
            $name = $node->name->toString();
            $fqfn = $this->qualify($name);
            $this->callableStack[] = $fqfn;
            $this->pushScope($node->params);
            $this->facts->addSymbol([
                'kind' => 'function',
                'name' => $name,
                'fqcn' => $fqfn,
                'sourceBoundary' => $this->methodBoundary($node, $name, $fqfn),
                'namespace' => $this->namespace,
                'params' => $this->params($node->params),
                'returnTypes' => $this->returnTypeHints($node->returnType, $node->getDocComment()),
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
            // M-P2 Symfony 路由：#[Route] / #[Get]/#[Post]… 属性 → 入口可达性
            //（action 统一短类名@方法 形态，routeEntryIds 兼容解析）
            if ($className !== 'file-scope') {
                $this->recordAttributeRoutes($node, $className, $method);
            }
            // M-P1 构造器属性提升（PHP 8 promoted）：无赋值语句，直接登记属性类型
            if ($className !== 'file-scope' && strtolower($method) === '__construct') {
                foreach ($node->params as $param) {
                    if ($param instanceof Node\Param && method_exists($param, 'isPromoted') && $param->isPromoted()
                        && $param->type instanceof Node\Name && !$param->type->isSpecialClassName()
                        && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                        $this->classPropTypes[strtolower($className) . '\\' . strtolower($param->var->name)]
                            = $this->qualifyName($param->type);
                    }
                }
            }
            $this->pushScope($node->params);
            $this->facts->addSymbol([
                'kind' => 'method',
                'name' => $method,
                'fqcn' => $id,
                'sourceBoundary' => $this->methodBoundary($node, $method, $id),
                'className' => $className,
                'visibility' => $this->visibility($node),
                'static' => $node->isStatic(),
                'params' => $this->params($node->params),
                'returnTypes' => $this->returnTypeHints($node->returnType, $node->getDocComment()),
                'file' => $this->file,
                'startLine' => $node->getStartLine(),
                'endLine' => $node->getEndLine(),
            ]);
            return null;
        }
        if ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFunction) {
            // TODO-065 批次 B：闭包作用域（ADR-2）——继承宿主 varTypes/literals，
            // 形参类型覆盖同名键。与方法语义 pushScope 的差别即「不清空」：
            // use 捕获变量的类型提示必须保留（防修 A 断 B）。
            $this->pushClosureScope($node->params);
            return null;
        }
        if ($node instanceof Node\Expr\Assign) {
            $this->trackAssignment($node);
            return null;
        }
        if ($node instanceof Node\Expr\FuncCall) {
            $extra = [];
            if ($node->name instanceof Node\Expr\Variable && is_string($node->name->name)) {
                // 可变函数 $fn(...)：字面量赋值已知时给解析器提示（M-P1）
                $lit = $this->stringLiterals['$' . strtolower($node->name->name)] ?? null;
                if ($lit !== null) {
                    $extra['functionNameLiteral'] = $lit;
                }
            }
            $fnTarget = $node->name instanceof Node\Name
                ? $this->qualifyFunctionName($node->name)
                : $this->nodeName($node->name);
            $this->recordCall('function', $fnTarget, CallArgs::of($node), $node, $extra);
            $this->recordCallableDispatch($node);
            return null;
        }
        if ($node instanceof Node\Expr\StaticCall) {
            $class = $this->resolveStaticCallClass($node);
            $method = $this->nodeName($node->name);
            $target = $class !== '' && $method !== '' ? $class . '::' . $method : '';
            $extra = [];
            // $class::$m() 动态类名：字面量赋值提示
            if ($node->class instanceof Node\Expr\Variable && is_string($node->class->name)) {
                $lit = $this->stringLiterals['$' . strtolower($node->class->name)] ?? null;
                if ($lit !== null) {
                    $extra['classLiteral'] = $lit;
                }
            }
            $this->recordCall('static', $target, CallArgs::of($node), $node, $extra);
            $this->recordRoute($node, $class, $method);
            return null;
        }
        if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
            // TODO-065：NullsafeMethodCall 与 MethodCall 在调用图上同构（ADR-1）——
            // ? 只影响空接收者短路，不改变目标集；to 复用普通形态（不带 ?），
            // 否则 SymbolIndexer 的 $this-> 正则与 receiver 文本匹配失配（图侧丢边致可达性误降）。
            $receiver = $this->nodeName($node->var);
            $method = $this->nodeName($node->name);
            $target = $receiver !== '' && $method !== '' ? $receiver . '->' . $method : $method;
            $extra = $this->receiverTypeHint($node->var);
            // M-P2 CodeIgniter4：$routes->get/post/...('/uri', 'Ctrl::method')（app/Config/Routes.php）
            $this->recordCiRoute($node, $receiver, $method);
            if ($node->name instanceof Node\Expr\Variable && is_string($node->name->name)) {
                // $obj->$m() 动态方法名：字面量已知给精确提示，未知标 dynamicName
                $lit = $this->stringLiterals['$' . strtolower($node->name->name)] ?? null;
                if ($lit !== null) {
                    $extra['methodNameLiteral'] = $lit;
                } else {
                    $extra['dynamicName'] = true;
                }
            }
            $this->recordCall('instance', $target, CallArgs::of($node), $node, $extra);
            return null;
        }
        if ($node instanceof Node\Expr\Include_) {
            // TODO-066（ADR-C）：include 边档案化增强——字面量可解析路径时 to=被包含文件
            // 相对路径 + resolvedIncludePath 字段；不产 calleeLogicalId（file-scope 已是入口，
            // 不建 CALLS 边）。不可解析维持 to='include' + targetExpr（动态路径由 sink 兜底）。
            $resolved = IncludePathResolver::resolve($node->expr, $this->file, $this->projectPath);
            $this->recordCall('include', $resolved ?? 'include', [], $node, array_filter([
                'targetExpr' => $this->exprText($node->expr),
                'resolvedIncludePath' => $resolved,
            ], static fn($v): bool => $v !== null));
        }
        return null;
    }

    public function leaveNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Namespace_) {
            $this->namespace = '';
            $this->useMap = [];
            $this->useFunctionMap = [];
        } elseif ($node instanceof Node\Stmt\Class_ || $node instanceof Node\Stmt\Interface_ || $node instanceof Node\Stmt\Enum_) {
            // M-G1 缺陷修复：接口声明符号原先从不输出（Interface_ 只在 enterNode 压栈，
            // leaveNode 无 pop 分支——符号永压栈底，语义层接口节点缺失、IMPLEMENTS 边被静默跳过）
            // TODO-065 批次 C：Enum_ 同一落档路径（enterNode 压栈 → leave 落符号并弹栈）
            array_pop($this->classStack);
            $symbol = array_pop($this->classSymbolStack);
            if ($symbol !== null) {
                $this->facts->addSymbol($symbol);
            }
        } elseif ($node instanceof Node\Stmt\Trait_) {
            array_pop($this->classStack);
        } elseif ($node instanceof Node\Stmt\Function_ || $node instanceof Node\Stmt\ClassMethod) {
            array_pop($this->callableStack);
            $this->popScope();
        } elseif ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFunction) {
            // TODO-065 批次 B：闭包作用域弹出（标准作用域语义——闭包内写入不外溢宿主）
            $this->popScope();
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

    /** 进入新 callable 作用域：保存现场，按形参类型声明初始化 varTypes。 */
    private function pushScope(array $params): void
    {
        $this->scopeStack[] = ['varTypes' => $this->varTypes, 'literals' => $this->stringLiterals,
            'returnOf' => $this->varReturnOf];
        $this->varTypes = [];
        $this->stringLiterals = [];
        $this->varReturnOf = [];
        foreach ($params as $param) {
            if ($param instanceof Node\Param
                && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)
                && $param->type instanceof Node\Name && !$param->type->isSpecialClassName()) {
                $this->varTypes['$' . strtolower($param->var->name)] = $this->qualifyName($param->type);
            }
        }
    }

    private function popScope(): void
    {
        $saved = array_pop($this->scopeStack);
        if ($saved !== null) {
            $this->varTypes = $saved['varTypes'];
            $this->stringLiterals = $saved['literals'];
            $this->varReturnOf = $saved['returnOf'] ?? [];
        }
    }

    /**
     * 闭包作用域（TODO-065 批次 B，ADR-2）：继承宿主 varTypes/literals（use 捕获
     * 变量的类型提示保留），闭包形参类型覆盖同名键（PHP 形参遮蔽语义）。
     * 与 pushScope 的唯一差别：不清空。闭包内写入在 popScope 时随现场恢复丢弃
     * （标准作用域语义，宿主同名变量不被闭包内赋值污染）。
     *
     * @param list<Node\Param> $params
     */
    private function pushClosureScope(array $params): void
    {
        $this->scopeStack[] = ['varTypes' => $this->varTypes, 'literals' => $this->stringLiterals,
            'returnOf' => $this->varReturnOf];
        foreach ($params as $param) {
            if ($param instanceof Node\Param
                && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)
                && $param->type instanceof Node\Name && !$param->type->isSpecialClassName()) {
                $this->varTypes['$' . strtolower($param->var->name)] = $this->qualifyName($param->type);
            }
        }
    }

    /** M-P1 作用域追踪：$var = new X（类型）、$var = 'lit'（动态名字面量）、$this->prop = new X（类属性类型表）。 */
    private function trackAssignment(Node\Expr\Assign $node): void
    {
        if ($node->var instanceof Node\Expr\Variable && is_string($node->var->name)) {
            $key = '$' . strtolower($node->var->name);
            if ($node->expr instanceof Node\Expr\New_ && $node->expr->class instanceof Node\Name) {
                $this->varTypes[$key] = $this->qualifyName($node->expr->class);
            } elseif ($node->expr instanceof Node\Scalar\String_) {
                $this->stringLiterals[$key] = $node->expr->value;
            } elseif (($containerClass = $this->containerMakeClass($node->expr)) !== null) {
                // Q2 服务容器构造点（图侧提示同构）：app(X::class)/App::make/Container::get
                $this->varTypes[$key] = $containerClass;
            } elseif (($returnOf = $this->callReturnOfHint($node->expr)) !== null) {
                // P1 返回类型推断：$var = <调用>（new/容器之外的调用赋值）——记录来源调用，
                // 由 SymbolIndexer 按全局返回类型表二段解析（extractor 单文件视角拿不到被调方类型）
                $this->varReturnOf[$key] = $returnOf;
            }
            return;
        }
        if (($node->var instanceof Node\Expr\PropertyFetch || $node->var instanceof Node\Expr\NullsafePropertyFetch)
            && $node->var->var instanceof Node\Expr\Variable
            && strtolower((string) $node->var->var->name) === 'this'
            && $node->var->name instanceof Node\Identifier) {
            $type = null;
            if ($node->expr instanceof Node\Expr\New_ && $node->expr->class instanceof Node\Name) {
                $type = $this->qualifyName($node->expr->class);
            } elseif ($node->expr instanceof Node\Expr\Variable && is_string($node->expr->name)) {
                // Laravel 构造注入主形态：$this->gw = $gw（形参类型声明）
                $type = $this->varTypes['$' . strtolower($node->expr->name)] ?? null;
            }
            $class = $this->currentClass();
            if ($type !== null && $class !== null) {
                $this->classPropTypes[strtolower($class) . '\\' . strtolower($node->var->name->toString())] = $type;
            }
        }
    }

    /** 实例调用接收者类型提示：局部 varTypes / $this->prop 类属性表。 @return array<string, mixed> */
    private function receiverTypeHint(Node\Expr $receiver): array
    {
        if ($receiver instanceof Node\Expr\Variable && is_string($receiver->name)) {
            $type = $this->varTypes['$' . strtolower($receiver->name)] ?? null;
            if ($type !== null) {
                return ['receiverType' => $type];
            }
            $returnOf = $this->varReturnOf['$' . strtolower($receiver->name)] ?? null;
            if ($returnOf !== null) {
                return ['receiverReturnOf' => $returnOf];
            }
            return [];
        }
        if ($receiver instanceof Node\Expr\PropertyFetch
            || $receiver instanceof Node\Expr\NullsafePropertyFetch) {
            if ($receiver->var instanceof Node\Expr\Variable
                && strtolower((string) $receiver->var->name) === 'this'
                && $receiver->name instanceof Node\Identifier) {
                $class = $this->currentClass();
                if ($class !== null) {
                    $type = $this->classPropTypes[strtolower($class) . '\\' . strtolower($receiver->name->toString())] ?? null;
                    if ($type !== null) {
                        return ['receiverType' => $type];
                    }
                }
            }
            return [];
        }
        // P1 链式调用：接收者是调用表达式（$typed->factory()->handle()）——内层调用的
        // 返回类型提示透传给外层（extractor 侧只给「来源调用」，类型由 SymbolIndexer 查表）
        if ($receiver instanceof Node\Expr\MethodCall || $receiver instanceof Node\Expr\NullsafeMethodCall) {
            $hint = $this->callReturnOfHint($receiver);
            return $hint !== null ? ['receiverReturnOf' => $hint] : [];
        }
        // M2.1 内联 new 接收者：(new Terminal())->exec() ——new 表达式类名即接收者类型
        // （buildadmin 实测：Web 终端入口因该形态未解析被判 NOT_REACHABLE，真 sink 被丢弃）
        if ($receiver instanceof Node\Expr\New_ && $receiver->class instanceof Node\Name) {
            return ['receiverType' => $this->qualifyName($receiver->class)];
        }
        return [];
    }

    /**
     * 调用表达式的「返回来源」提示：静态类名/已知接收类型 + 方法名。
     * 接收类型未知时 target 用 '->method' 动态形态（receiverType=null）。
     * @return array{target: string, receiverType: ?string}|null
     */
    private function callReturnOfHint(Node\Expr $expr): ?array
    {
        if ($expr instanceof Node\Expr\StaticCall && $expr->class instanceof Node\Name) {
            $method = $expr->name instanceof Node\Identifier ? $expr->name->toString() : '';
            if ($method === '') {
                return null;
            }
            return ['target' => $this->qualifyName($expr->class) . '::' . $method, 'receiverType' => null];
        }
        if ($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall) {
            if (!$expr->name instanceof Node\Identifier) {
                return null;
            }
            $method = $expr->name->toString();
            $receiverHint = $this->receiverTypeHint($expr->var);
            $receiverType = $receiverHint['receiverType'] ?? null;
            if ($receiverType !== null) {
                return ['target' => $receiverType . '::' . $method, 'receiverType' => $receiverType];
            }
            // 接收类型未知：保持动态形态（'->method'），类内 $this->method() 可由 indexer
            // 按 caller 类补全（resolveCalleeTargets 的 from 上下文）
            return ['target' => '->' . $method, 'receiverType' => null];
        }
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            return ['target' => $this->qualifyFunctionName($expr->name), 'receiverType' => null];
        }
        return null;
    }

    /**
     * call_user_func / call_user_func_array（M-P1）：静态可解析形态合成调用边——
     * 'fn' / 'Cls::m' 字符串、[$obj|'Cls'|Cls::class, 'm'] 数组；不可解析保持原函数行（无目标）。
     */
    private function recordCallableDispatch(Node\Expr\FuncCall $node): void
    {
        if (!$node->name instanceof Node\Name) {
            return;
        }
        $short = strtolower($node->name->getLast());
        if ($short !== 'call_user_func' && $short !== 'call_user_func_array') {
            return;
        }
        $args = CallArgs::of($node);
        if (!isset($args[0])) {
            return;
        }
        $spec = $args[0]->value;
        if ($spec instanceof Node\Scalar\String_) {
            $this->recordCall(str_contains($spec->value, '::') ? 'static' : 'function', $spec->value, [], $node);
            return;
        }
        if ($spec instanceof Node\Expr\Array_ && count($spec->items) >= 2
            && $spec->items[0] !== null && $spec->items[1] !== null) {
            $target0 = $spec->items[0]->value;
            $target1 = $spec->items[1]->value;
            if ($target1 instanceof Node\Scalar\String_) {
                if ($target0 instanceof Node\Scalar\String_) {
                    $this->recordCall('static', $target0->value . '::' . $target1->value, [], $node);
                } elseif ($target0 instanceof Node\Expr\ClassConstFetch && $target0->class instanceof Node\Name) {
                    $this->recordCall('static', $target0->class->toString() . '::' . $target1->value, [], $node);
                } elseif ($target0 instanceof Node\Expr\Variable || $target0 instanceof Node\Expr\PropertyFetch) {
                    $this->recordCall('instance', '$dispatch->' . $target1->value, [], $node, $this->receiverTypeHint($target0));
                }
            }
        }
    }

    /** Q2 服务容器字面量类名（图侧）：app(X::class)/App::make(X::class)/Container::get(X::class)。 */
    private function containerMakeClass(Node\Expr $expr): ?string
    {
        $isContainer = false;
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            $isContainer = in_array(strtolower($expr->name->getLast()), ['app', 'resolve'], true);
        } elseif ($expr instanceof Node\Expr\StaticCall && $expr->class instanceof Node\Name) {
            $classShort = strtolower($expr->class->getLast());
            $method = $expr->name instanceof Node\Identifier ? strtolower($expr->name->toString()) : '';
            $isContainer = ($classShort === 'app' && $method === 'make')
                || ($classShort === 'container' && in_array($method, ['get', 'make'], true));
        }
        if (!$isContainer) {
            return null;
        }
        $args = CallArgs::of($expr);
        if (isset($args[0]) && $args[0]->value instanceof Node\Expr\ClassConstFetch
            && $args[0]->value->class instanceof Node\Name
            && !$args[0]->value->class->isSpecialClassName()) {
            return $this->qualifyName($args[0]->value->class);
        }
        return null;
    }

    /** Symfony PHP 属性路由：#[Route('/path')]、#[Get]/#[Post]/#[Put]/#[Delete]/#[Patch]。 */
    private function recordAttributeRoutes(Node\Stmt\ClassMethod $node, string $classFqcn, string $method): void
    {
        foreach ($node->attrGroups as $group) {
            foreach ($group->attrs as $attr) {
                $name = strtolower($attr->name->getLast());
                $httpMethod = $this->attributeHttpMethod($name);
                if ($httpMethod === null) {
                    continue;
                }
                $uri = '/';
                $args = $attr->args;
                if (isset($args[0]) && $args[0]->value instanceof Node\Scalar\String_) {
                    $uri = $args[0]->value->value;
                }
                $short = str_contains($classFqcn, '\\')
                    ? substr($classFqcn, strrpos($classFqcn, '\\') + 1) : $classFqcn;
                $this->facts->addRoute([
                    'framework' => 'SYMFONY',
                    'httpMethod' => $httpMethod,
                    'uri' => $uri,
                    'action' => $short . '@' . $method,
                    'file' => $this->file,
                    'line' => $node->getStartLine(),
                ]);
            }
        }
    }

    /** @return string|null 属性名映射 HTTP 方法（Route 以首个参数为 path） */
    private function attributeHttpMethod(string $attrShortLower): ?string
    {
        if ($attrShortLower === 'route') {
            return 'ANY';
        }
        return in_array($attrShortLower, ['get', 'post', 'put', 'patch', 'delete'], true)
            ? strtoupper($attrShortLower) : null;
    }

    /** CI4 路由：$routes->get('/uri', 'Home::index')（action 'Cls::m' 归一 '@'）。 */
    /** @param Node\Expr\MethodCall|Node\Expr\NullsafeMethodCall $node */
    private function recordCiRoute(Node\Expr\MethodCall|Node\Expr\NullsafeMethodCall $node, string $receiver, string $method): void
    {
        if ($receiver !== '$routes') {
            return;
        }
        $methodLower = strtolower($method);
        if (!in_array($methodLower, ['get', 'post', 'put', 'patch', 'delete', 'add', 'match'], true)) {
            return;
        }
        $args = CallArgs::of($node);
        $uri = $this->argString($args[0] ?? null);
        $action = $this->argString($args[1] ?? null);
        if ($uri === null || $action === null || !str_contains($action, '::')) {
            return;
        }
        $this->facts->addRoute([
            'framework' => 'CODEIGNITER',
            'httpMethod' => $methodLower === 'add' || $methodLower === 'match' ? 'ANY' : strtoupper($methodLower),
            'uri' => $uri,
            'action' => str_replace('::', '@', $action),
            'file' => $this->file,
            'line' => $node->getStartLine(),
        ]);
    }

    private function recordRoute(Node\Expr\StaticCall $node, string $class, string $method): void
    {
        $classLower = strtolower(trim($class, '\\'));
        $methodLower = strtolower($method);
        // Laravel 门面（use 导入后 FQCN 形态）与 ThinkPHP 门面（think\facade\Route，M2.2）
        if (!in_array($classLower, [
            'route', 'illuminate\\support\\facades\\route', 'think\\facade\\route', 'think\\route',
        ], true)) {
            return;
        }
        if (!in_array($methodLower, ['get', 'post', 'put', 'patch', 'delete', 'any', 'match'], true)) {
            return;
        }
        $args = CallArgs::of($node);
        $uri = $this->argString($args[0] ?? null);
        $action = $this->routeAction($args[1] ?? null);
        $this->facts->addRoute([
            // 门面形态判别：think\facade\route 记 THINKPHP（斜杠 action 解析在 TaintEngine 侧）
            'framework' => str_starts_with($classLower, 'think') ? 'THINKPHP' : 'LARAVEL',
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

    /** StaticCall 类名：Name 节点走 use/namespace 限定（跨文件 use 导入不断链）。 */
    private function resolveStaticCallClass(Node\Expr\StaticCall $node): string
    {
        if ($node->class instanceof Node\Name) {
            return $this->qualifyName($node->class);
        }
        return $this->nodeName($node->class);
    }

    /** 全局函数调用名：use function + 同命名空间解析。 */
    private function qualifyFunctionName(string|Node\Name $name): string
    {
        $fullyQualified = $name instanceof Node\Name && $name->isFullyQualified();
        $name = $name instanceof Node\Name ? $name->toString() : $name;
        $name = trim($name, '\\');
        if ($name === '') {
            return $name;
        }
        if ($fullyQualified) {
            return $name;
        }
        $lower = strtolower($name);
        if (isset($this->useFunctionMap[$lower])) {
            return $this->useFunctionMap[$lower];
        }
        return $this->qualify($name);
    }

    /** 按 PHP 名称解析规则应用 use/namespace，保留 self/static/parent 特殊名。 */
    private function qualifyName(string|Node\Name $name): string
    {
        $fullyQualified = $name instanceof Node\Name && $name->isFullyQualified();
        $name = $name instanceof Node\Name ? $name->toString() : $name;
        $name = trim($name, '\\');
        if ($name === '') {
            return $name;
        }
        if (in_array(strtolower($name), ['self', 'static', 'parent'], true)) {
            return $name;
        }
        if ($fullyQualified) {
            return $name;
        }
        if (str_starts_with(strtolower($name), 'namespace\\')) {
            return $this->qualify(substr($name, strlen('namespace\\')));
        }
        $parts = explode('\\', $name);
        $first = strtolower((string) array_shift($parts));
        $suffix = implode('\\', $parts);
        if (isset($this->useMap[$first])) {
            return rtrim($this->useMap[$first], '\\')
                . ($suffix !== '' ? '\\' . $suffix : '');
        }
        if ($suffix !== '') {
            return $this->qualify($name);
        }
        $lower = strtolower($name);
        if (isset($this->useMap[$lower])) {
            return $this->useMap[$lower];
        }
        return $this->qualify($name);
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

    /**
     * 类级 docblock @property（含 @property-read/@property-write）：IDE helper 主形态，
     * 框架注入属性（$request/$app 等）或懒加载属性的权威类型来源。
     */
    private function registerDocblockProperties(Node\Stmt\Class_ $node, string $fqcn): void
    {
        $doc = $node->getDocComment();
        if ($doc === null) {
            return;
        }
        if (preg_match_all(
            '/^\s*\*?\s*@(?:phpstan-)?property(?:-read|-write)?\s+([A-Za-z\\][A-Za-z0-9_\\|<>\[\]]*)\s+\$(\w+)/im',
            $doc->getText(),
            $matches,
            PREG_SET_ORDER
        ) === 0) {
            return;
        }
        foreach ($matches as $match) {
            $type = $this->cleanDocType($match[1]);
            if ($type === null) {
                continue;
            }
            $this->classPropTypes[strtolower($fqcn) . '\\' . strtolower($match[2])] = $type;
        }
    }

    /** 属性声明 docblock：@phpstan-var 优先于 @var（更精确的泛型标注惯例）。 */
    private function docblockPropertyType(?\PhpParser\Comment\Doc $doc): ?string
    {
        if ($doc === null) {
            return null;
        }
        foreach ($this->docblockTagTypes($doc->getText(), 'var') as $candidate) {
            $clean = $this->cleanDocType($candidate);
            if ($clean !== null) {
                return $clean;
            }
        }
        return null;
    }

    /**
     * docblock 行锚定标签解析：@tag 必须位于注释行首段（剥 * 前缀后），类型限定
     * 类型形态字符集——防散文中提及 @var/@return（"真实类型在 @return docblock。"）
     * 被误当注解（cleanDocType 兜底剔除标点/中文，但首个候选即返回会短路真注解）。
     * @return list<string>
     */
    private function docblockTagTypes(string $text, string $tag): array
    {
        $out = [];
        if (preg_match_all(
            '/^\s*\*?\s*@(?:phpstan-)?' . $tag . '(?:-read|-write)?\s+([A-Za-z\\][A-Za-z0-9_\\|<>\[\]]*)/im',
            $text,
            $matches,
            PREG_SET_ORDER
        ) !== false) {
            foreach ($matches as $match) {
                $out[] = $match[1];
            }
        }
        return $out;
    }

    /**
     * 方法/函数返回类型（P1 返回类型推断的权威表）：
     * 原生返回类型声明 + docblock @return 的类类型（并集保留，数组/标量剔除）。
     * @return list<string>
     */
    private function returnTypeHints(Node\Name|Node\Identifier|Node\NullableType|Node\IntersectionType|Node\UnionType|null $returnType, ?\PhpParser\Comment\Doc $doc): array
    {
        $types = [];
        $typeName = $returnType instanceof Node\NullableType ? $returnType->type : $returnType;
        // UnionType（A|B）/IntersectionType 取首个 Name 段（返回类型推断取主形态）
        if ($typeName instanceof Node\UnionType || $typeName instanceof Node\IntersectionType) {
            foreach ($typeName->types as $part) {
                if ($part instanceof Node\Name && !$part->isSpecialClassName()) {
                    $types[] = $this->qualifyName($part);
                    break;
                }
            }
            $typeName = null;
        }
        if ($typeName instanceof Node\Name && !$typeName->isSpecialClassName()) {
            $types[] = $this->qualifyName($typeName);
        }
        if ($doc !== null) {
            foreach ($this->docblockTagTypes($doc->getText(), 'return') as $union) {
                foreach (explode('|', $union) as $candidate) {
                    $clean = $this->cleanDocType($candidate);
                    if ($clean !== null && !in_array($clean, $types, true)) {
                        $types[] = $clean;
                    }
                }
            }
        }
        return $types;
    }

    /** docblock 类型清洗：剔 null/mixed/标量/数组/泛型容器；首段大写或含命名空间视为类并限定。 */
    private function cleanDocType(string $raw): ?string
    {
        $raw = trim($raw, " \t");
        if ($raw === '' || str_ends_with($raw, '[]')) {
            return null;
        }
        if (str_contains($raw, '<')) {
            $raw = substr($raw, 0, (int) strpos($raw, '<'));
        }
        if ($raw === '' || !preg_match('/^(?:\\\\?[A-Za-z_][A-Za-z0-9_]*\\\\)+[A-Za-z_][A-Za-z0-9_]*$|^[A-Z][A-Za-z0-9_]*$/', $raw)) {
            return null;
        }
        return $this->qualifyName($raw);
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
        if ($node instanceof Node\Expr\PropertyFetch || $node instanceof Node\Expr\NullsafePropertyFetch) {
            // TODO-065：nullsafe 属性读取按普通形态打印（不带 ?），与 ADR-1 的 to 归一一致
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
