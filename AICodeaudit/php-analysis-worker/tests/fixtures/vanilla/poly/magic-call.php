<?php
// M-P1 __call 魔术兜底：未知方法调用经 __call 转发到 Sink
class Proxy
{
    public function __call($name, $args)
    {
        mysqli_query($link, "SELECT * FROM ops WHERE name = '" . $args[0] . "'");
    }
}

function run()
{
    $proxy = new Proxy();
    $proxy->anything($_GET['q'] ?? '');
}
