<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Ast;

use PhpParser\Node;

/**
 * CallLike 实参安全读取：一等公民可调用形态 `foo(...)` / `$obj->m(...)`
 * 不是调用而是函数值引用，php-parser 的 getArgs() 在该形态触发断言
 * assert(!$this->isFirstClassCallable())（真实 Laravel/ThinkPHP 项目暴露）。
 * 该形态无实参，返回空表。
 */
final class CallArgs
{
    /** @return list<Node\Arg> */
    public static function of(Node\Expr\CallLike $node): array
    {
        return $node->isFirstClassCallable() ? [] : $node->getArgs();
    }
}
