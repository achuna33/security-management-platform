<?php
// M-P1 call_user_func 三形态：字符串函数 / 静态方法 / [实例, 方法名]
function emit($msg)
{
    echo $msg;
}

class Mailer
{
    public static function sendStatic($body)
    {
        echo $body;
    }

    public function send($body)
    {
        echo $body;
    }
}

function run()
{
    $mailer = new Mailer();
    call_user_func('emit', $_GET['a'] ?? '');
    call_user_func('Mailer::sendStatic', $_GET['b'] ?? '');
    call_user_func([$mailer, 'send'], $_GET['c'] ?? '');
}
