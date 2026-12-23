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

    /**
     * M-defect1 展开实参静态展开：`foo(...['a', 'k' => $v])` 展开为位置/命名实参序列。
     * 仅可确定字面量数组（字符串键 → 命名实参，无键/整数键 → 位置实参按出现序）；
     * 乱序整数键的精确槽位语义不建模（罕见形态按序近似，may 口径）。
     * 非字面量、椭圆缺项、嵌套展开（[...$other]）、动态键 → null（调用方保守处理）。
     *
     * @return list<Node\Arg>|null
     */
    public static function expandLiteralArray(Node\Expr $expr): ?array
    {
        if (!$expr instanceof Node\Expr\Array_) {
            return null;
        }
        $out = [];
        foreach ($expr->items as $item) {
            if ($item === null || $item->unpack) {
                return null;
            }
            if ($item->key === null || $item->key instanceof Node\Scalar\LNumber) {
                $out[] = new Node\Arg($item->value);
                continue;
            }
            if ($item->key instanceof Node\Scalar\String_) {
                $out[] = new Node\Arg($item->value, ['name' => new Node\Identifier($item->key->value)]);
                continue;
            }
            return null;
        }
        return $out;
    }
}
