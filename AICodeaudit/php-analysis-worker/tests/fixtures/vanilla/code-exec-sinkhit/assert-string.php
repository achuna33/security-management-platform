<?php
// §7.3：assert 字符串形态条件命中（PHP7+ 默认不执行字符串）→ CANDIDATE
$user = 'guest';
assert('$user == "admin"');
