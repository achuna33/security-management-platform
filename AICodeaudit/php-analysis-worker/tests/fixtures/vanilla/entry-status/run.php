<?php
// T-01 entryReachStatus 三值状态回归：
// - run→m1→s1..s8 结构链 9 跳（> 默认帽 8），污点证明链（s1 起 Source）≤ 8 跳 →
//   capped BFS 找不到入口链但全局（无帽）可达 → PROVEN + entryReachStatus=truncated
//   且链非空（消灭「PROVEN 落库但 entryReach 静默为空」）；
// - dead()：私有无调用方、Source 在方法体内 → PROVEN 先行、不可达降级 NOT_REACHABLE
//   且 entryReachStatus=isolated。
class Deep {
    public function run() { $this->m1(); }
    private function m1() { $this->s1(); }
    private function s1() { $x = $_GET['q']; $this->s2($x); }
    private function s2($x) { $this->s3($x); }
    private function s3($x) { $this->s4($x); }
    private function s4($x) { $this->s5($x); }
    private function s5($x) { $this->s6($x); }
    private function s6($x) { $this->s7($x); }
    private function s7($x) { $this->s8($x); }
    private function s8($x) { mysqli_query($db, 'SELECT ' . $x); }
    private function dead() { mysqli_query($db, 'SELECT ' . $_GET['z']); }
}
(new Deep())->run();
