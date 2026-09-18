<?php
// Q2 入口集扩展：队列 Job（implements ShouldQueue）的 handle 入口（无路由也应可达）
interface ShouldQueue {}
class SyncJob implements ShouldQueue
{
    public function handle($req)
    {
        $v = $_POST['v'] ?? '';
        system('echo ' . $v);
    }
}
