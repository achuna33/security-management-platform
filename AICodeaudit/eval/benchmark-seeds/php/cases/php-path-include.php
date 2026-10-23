<?php
// 漏洞：路径穿越/任意包含——用户输入拼接 include 路径（规则内 taint）
function render() {
    $page = $_GET['page'];
    include('/var/www/pages/' . $page . '.php');
}
