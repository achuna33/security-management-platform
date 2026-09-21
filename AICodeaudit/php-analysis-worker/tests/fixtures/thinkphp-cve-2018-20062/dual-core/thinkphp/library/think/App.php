<?php
namespace think;

class App
{
    public static function module($result, $config, $convert = null)
    {
        $controller = is_array($result) ? ($result[1] ?? 'Index') : $result;
        // 移除控制器名正则检查，恢复 CVE-2018-20062 漏洞（允许通过 \ 注入任意类）
        // if (!preg_match('/^[A-Za-z](\w|\.)*$/', $controller)) {
        //     throw new \Exception('controller not exists:' . $controller);
        // }
        return $controller;
    }

    public static function invokeFunction($function, $vars = [])
    {
        $reflect = new \ReflectionFunction($function);
        $args = self::bindParams($reflect, $vars);
        return $reflect->invokeArgs($args);
    }

    private static function bindParams($reflect, $vars = [])
    {
        if (empty($vars)) {
            $vars = Request::instance()->param();
        }
        return $vars;
    }
}
