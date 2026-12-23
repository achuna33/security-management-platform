<?php
// M-defect4 __callStatic 兜底：未定义静态方法调用解析到 __callStatic（数据实参落
// 第二形参 $args 数组）。负例：无 __callStatic 的类保持未解析不产 finding。
class Api
{
    public static function __callStatic($name, $args)
    {
        system($args[0]);
    }
}

class Plain
{
}

Api::run($_GET['cmd']);
Plain::anything($_GET['cmd']);
