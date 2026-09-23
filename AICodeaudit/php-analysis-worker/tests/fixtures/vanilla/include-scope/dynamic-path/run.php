<?php

/**
 * TODO-066 S2：变量路径 include 不可静态解析——file-inclusion sink 兜底行为不变。
 */
$tpl = $_GET['tpl'];
include $tpl;
