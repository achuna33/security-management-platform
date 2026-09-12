<?php
// P1 XXE：@ 抑制 + stripslashes 透传形态的用户 XML 解析
$xml = stripslashes($_POST['xml'] ?? '');
$parsed = @simplexml_load_string($xml);
