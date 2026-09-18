<?php
// M-P1 多态并集：形参类型为接口 → 全部实现 may 传播（两实现各有 Sink，均应命中）
interface Handler
{
    public function handle($payload);
}

class SqlHandler implements Handler
{
    public function handle($payload)
    {
        mysqli_query($link, "SELECT * FROM t WHERE p = '" . $payload . "'");
    }
}

class EchoHandler implements Handler
{
    public function handle($payload)
    {
        echo $payload;
    }
}

function dispatch(Handler $handler)
{
    $handler->handle($_GET['payload'] ?? '');
}
