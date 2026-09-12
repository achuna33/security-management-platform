<?php
// P0 反序列化：$_POST 直接进入 unserialize
$obj = unserialize($_POST['data']);
