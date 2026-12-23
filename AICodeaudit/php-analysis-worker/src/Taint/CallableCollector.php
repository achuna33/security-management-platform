<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Taint;

use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;

/**
 * 调用点收集 visitor（类/trait/enum 下的方法、顶层与嵌套命名函数；
 * logicalId 与 SymbolIndex 约定一致）。
 *
 * M-defect8 嵌套命名函数：方法体内 `function f(){}` 是 PHP 的条件声明（宿主执行到
 * 才声明，声明后即全局函数）——按 may 保守语义照常收集并参与污点遍历（修复前
 * DONT_TRAVERSE_CHILDREN 跳过方法体导致嵌套函数不入 callables，调用图有符号、
 * 污点侧断链）。嵌套函数 class=null（全局函数归属，非宿主类方法）。
 */
final class CallableCollector extends NodeVisitorAbstract
{
    /** @var list<array{node: Node\Stmt\ClassMethod|Node\Stmt\Function_, file: string, class: ?string, params: list<?string>}> */
    public array $entries = [];
    private string $namespace = '';
    private string $class = '';

    /** M-defect8：方法嵌套深度（>0 = 处于某方法体内，Function_ 视为全局函数） */
    private int $methodDepth = 0;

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
        if ($node instanceof Node\Stmt\ClassMethod) {
            $this->methodDepth++;
            $this->entries[] = [
                'node' => $node,
                'file' => $this->file,
                'name' => $node->name->toString(),
                'class' => $this->class !== '' ? $this->class : null,
                'visibility' => $this->visibilityOf($node),
                'params' => $this->paramNames($node),
            ];
            return null;
        }
        if ($node instanceof Node\Stmt\Function_) {
            // M-defect8：嵌套在方法体内的命名函数是全局函数（当前命名空间条件声明），
            // 不归属宿主类；顶层函数 class 本来为空。二者统一 null 归属。
            $this->entries[] = [
                'node' => $node,
                'file' => $this->file,
                'name' => $node->name->toString(),
                'class' => $this->methodDepth > 0 ? null : ($this->class !== '' ? $this->class : null),
                'visibility' => $this->visibilityOf($node),
                'params' => $this->paramNames($node),
            ];
            return null;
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
        } elseif ($node instanceof Node\Stmt\ClassMethod) {
            $this->methodDepth--;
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
