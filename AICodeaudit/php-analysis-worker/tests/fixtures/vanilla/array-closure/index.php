<?php
// M-defect5 数组字面量内嵌闭包：$cfg['run']($tainted) 解析到槽位闭包 pseudo-callee。
// 负例：闭包体内 Sink 实参为形参外干净变量时不产 finding。
$cfg = [
    'run' => function ($x) {
        mysqli_query($db, 'SELECT ' . $x);
    },
    'exec' => function ($c) {
        system($safeLiteral);
    },
];
$cfg['run']($_GET['id']);
$cfg['exec']($_GET['cmd']);

// ArrowFunction 变体（注册路径同闭包）
$handlers = ['log' => fn($m) => file_put_contents('/tmp/x', $m)];
$handlers['log']($_GET['msg']);
