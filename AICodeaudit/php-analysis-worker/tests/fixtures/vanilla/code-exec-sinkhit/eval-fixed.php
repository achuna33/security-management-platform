<?php
// §7.3：代码执行 Sink 命中即报——固定代码 eval（无污点）→ CANDIDATE，非 PROVEN/HIGH
$template = 'return 1 + 1;';
eval($template);
