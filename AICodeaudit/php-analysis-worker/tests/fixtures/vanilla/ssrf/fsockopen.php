<?php
// P1 SSRF：fsockopen 连接用户可控主机
$fp = fsockopen($_GET['host'], 80, $errno, $errstr, 5);
