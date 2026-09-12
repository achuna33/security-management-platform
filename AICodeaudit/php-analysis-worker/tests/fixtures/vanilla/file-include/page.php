<?php
// P0 文件包含：$_GET 控制 include 路径
$page = $_GET['page'];
include(__DIR__ . '/pages/' . $page);
