<?php
// @ 抑制符不应使 Sink 逃逸：@unserialize 用户可控数据
$obj = @unserialize($_GET['data']);
