<?php
// T-02 __invoke：$obj($tainted) 接收者类型已知时解析 __invoke 方法目标
//（此前落入不可解析动态调用盲区）
class Handler {
    public function __invoke($x) { system($x); }
}
$h = new Handler();
$h($_GET['cmd']);
