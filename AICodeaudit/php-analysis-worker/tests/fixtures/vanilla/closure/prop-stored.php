<?php
// T-02 属性闭包（跨方法）：构造器存 $this->cb = closure、他法调 $this->cb($tainted)
//（引擎级类属性闭包表，与 classPropTypes 构造注入同模式）
class Runner {
    private $cb;
    public function __construct() {
        $this->cb = function ($x) { system($x); };
    }
    public function run() {
        $this->cb($_GET['cmd']);
    }
}
(new Runner())->run();
