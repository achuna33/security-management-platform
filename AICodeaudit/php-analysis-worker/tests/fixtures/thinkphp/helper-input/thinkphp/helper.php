<?php
// ThinkPHP 5 风格助手：官方 input()/request() 不得被 T-04 当作用户遮蔽。

if (!function_exists('request')) {
    function request()
    {
        return \think\Request::instance();
    }
}

if (!function_exists('input')) {
    function input($key = '', $default = null, $filter = '')
    {
        if ($pos = strpos($key, '.')) {
            list($method, $key) = explode('.', $key, 2);
        } else {
            $method = 'param';
        }
        return request()->$method($key, $default, $filter);
    }
}

if (!function_exists('param')) {
    function param($key = '', $default = null)
    {
        return input($key, $default);
    }
}
