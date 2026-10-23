<?php
// 漏洞：XSS——用户输入未 htmlspecialchars 直接输出（规则内 taint）
function greet() {
    echo "<h1>Hello, " . $_GET['user'] . "!</h1>";
}
