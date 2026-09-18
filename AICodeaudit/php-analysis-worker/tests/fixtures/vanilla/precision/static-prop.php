<?php
// Q2 静态属性污点槽：self::$cache 跨方法传播
class Registry
{
    public static ?string $cache = null;

    public static function store($input)
    {
        self::$cache = $input;
    }

    public static function flush()
    {
        file_put_contents('/tmp/reg.log', Registry::$cache);
    }
}

function run()
{
    Registry::store($_GET['v'] ?? '');
    Registry::flush();
}
