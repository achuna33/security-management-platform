<?php

/**
 * TODO-065 批次 C fixture：PHP 8.1 enum 符号支持（双 enum 同名方法碰撞场景）。
 * 修复前：Enum_ 无处理——enum 不入符号索引（静态调用全断）、enum 方法体不被
 * 污点分析、两侧 logicalId 同名互相覆盖（图侧 #file-scope::labelA / 污点侧
 * #labelA），sink 全部漏检 0 finding。
 */
interface HasLabel
{
    public static function labelA($x);
}

enum Status implements HasLabel
{
    case Active;

    public static function labelA($x)
    {
        system('echo ' . $x);
    }
}

enum Other
{
    public static function labelA($x)
    {
        system('printf ' . $x);
    }
}

Status::labelA($_GET['q']);
Other::labelA($_GET['q']);
