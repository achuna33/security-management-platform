<?php
// 误报对照：XSS 输出已 htmlspecialchars 转义
$name = $_GET['name'];
echo htmlspecialchars($name);
