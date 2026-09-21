<?php
// T-03 Reflection 动态目标：函数名受用户输入控制（攻击者选函数）→ CANDIDATE
$fn = new ReflectionFunction($_GET['f']);
$fn->invoke();
