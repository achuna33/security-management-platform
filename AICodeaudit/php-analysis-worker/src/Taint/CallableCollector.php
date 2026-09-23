<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Taint;

use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;

/** 调用点收集 visitor（类/trait 下的方法、函数；logicalId 与 SymbolIndex 约定一致）。 */
final class CallableCollector extends NodeVisitorAbstract
{
    /** @var list<array{node: Node\Stmt\ClassMethod|Node\Stmt\Function_, file: string, class: ?string, params: list<?string>}> */
    public array $entries = [];
    private string $namespace = '';
    private string $class = '';

    public function __construct(private string $file)
    {
    }

    public function enterNode(Node $node)
    {
        if ($node instanceof Node\Stmt\Namespace_) {
            $this->namespace = $node->name ? $node->name->toString() : '';
            return null;
        }
        if ($node instanceof Node\Stmt\Class_ || $node instanceof Node\Stmt\Trait_ || $node instanceof Node\Stmt\Enum_) {
            // TODO-065 批次 C：enum 方法归属 enum FQCN——修复前 enum 方法 class=null
            // 导致 logicalId 落 #method（同名互相覆盖）且与图侧 #file-scope::m 口径分歧
            $name = $node->name ? $node->name->toString() : 'anonymous@' . $node->getStartLine();
            $this->class = $this->namespace !== '' ? $this->namespace . '\\' . $name : $name;
            return null;
        }
        if ($node instanceof Node\Stmt\ClassMethod || $node instanceof Node\Stmt\Function_) {
            $this->entries[] = [
                'node' => $node,
                'file' => $this->file,
                'name' => $node->name->toString(),
                'class' => $this->class !== '' ? $this->class : null,
                'visibility' => $this->visibilityOf($node),
                'params' => $this->paramNames($node),
            ];
            return NodeTraverser::DONT_TRAVERSE_CHILDREN;
        }
        return null;
    }

    public function leaveNode(Node $node)
    {
        // 离开类/trait/enum 后清空当前类上下文：后续顶层函数不得错标为该类方法
        // （M-P1 实测暴露：class X{} 之后定义同名顶层函数，会以 Class::fn 键覆盖真正的方法条目）
        if ($node instanceof Node\Stmt\Class_ || $node instanceof Node\Stmt\Trait_ || $node instanceof Node\Stmt\Enum_) {
            $this->class = '';
        } elseif ($node instanceof Node\Stmt\Namespace_) {
            $this->namespace = '';
        }
        return null;
    }

    /** 入口判定用：ClassMethod 可见性；全局函数视为 public。 */
    private function visibilityOf(Node\Stmt\ClassMethod|Node\Stmt\Function_ $node): string
    {
        if ($node instanceof Node\Stmt\ClassMethod && $node->isPrivate()) {
            return 'private';
        }
        if ($node instanceof Node\Stmt\ClassMethod && $node->isProtected()) {
            return 'protected';
        }
        return 'public';
    }

    /** @return list<?string> */
    private function paramNames(Node\Stmt\ClassMethod|Node\Stmt\Function_ $node): array
    {
        $names = [];
        foreach ($node->params as $param) {
            $names[] = $param->var instanceof Node\Expr\Variable && is_string($param->var->name)
                ? $param->var->name : null;
        }
        return $names;
    }
}
