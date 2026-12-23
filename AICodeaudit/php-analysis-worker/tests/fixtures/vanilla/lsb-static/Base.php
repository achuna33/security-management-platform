<?php
// M-defect3 static:: 晚静态绑定：Base::run 内 static::handle 的目标必须并集包含
// 子类覆写（与实例方法多态同口径）。负例：self:: 绑定定义类（不走 LSB）。
namespace App;

class Base
{
    public static function run(): void
    {
        static::handle($_GET['id']);
    }

    public static function runSelf(): void
    {
        self::handle($_GET['id']);
    }

    protected static function handle($x): void
    {
        // 基类实现不落 Sink：Sink 在子类覆写里
    }
}
