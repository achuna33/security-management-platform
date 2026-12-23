<?php
// 读侧：global 声明读 / $GLOBALS 精确键读 / extract 污染面未知变量读 / $_ENV 直读。
// 负例：$h 从未被写污点（global 读保持干净）；$GLOBALS['db_host'] 未跟踪键读干净；
// extract 污染面不作用于形参。
function readGlobal() { global $g; mysqli_query($db, 'SELECT ' . $g); }
function readGlobalsKey() { mysqli_query($db, 'SELECT ' . $GLOBALS['cfg']); }
function readExtracted($known) { extract($_GET); mysqli_query($db, 'SELECT ' . $unknownKey); }
function readEnv() { $mode = $_ENV['APP_MODE']; mysqli_query($db, 'SELECT ' . $mode); }
function readCleanGlobal() { global $h; mysqli_query($db, 'SELECT ' . $h); }
function readCleanGlobalsKey() { $safe = $GLOBALS['db_host']; mysqli_query($db, 'SELECT ' . $safe); }
