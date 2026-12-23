<?php
// M-defect2 全局污点面：global 声明写穿透 / $GLOBALS 写穿透 / extract($_GET) / $_ENV。
// bootstrap.php 文件级写入（global 声明 + 顶层裸赋值均写全局作用域）
$g = $_GET['x'];
$GLOBALS['cfg'] = $_POST['v'];
extract($_GET);
