<?php
// XSS：$_GET 未转义 echo 输出
$name = $_GET['name'];
echo "<h1>" . $name . "</h1>";
