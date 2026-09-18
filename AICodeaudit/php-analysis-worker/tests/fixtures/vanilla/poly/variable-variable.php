<?php
// M-P1 $$name 可变变量（§6.5.1）：污点命中但目标动态 → CANDIDATE，不入 PROVEN/HIGH
$name = $_GET['which'] ?? 'x';
$value = $$name;
echo $value;
