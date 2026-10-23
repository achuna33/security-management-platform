<?php
// 漏洞：调试端点无鉴权暴露——phpinfo + 配置 dump（规则外 config-combo）
if (isset($_GET['debug'])) {
    phpinfo();
    var_dump($GLOBALS);
}
