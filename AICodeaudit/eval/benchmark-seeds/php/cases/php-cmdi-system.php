<?php
// 漏洞：命令注入——用户输入进 shell 命令（规则内 taint）
function thumb() {
    $file = $_POST['file'];
    system("convert " . $file . " -resize 50x50 out.png");
}
