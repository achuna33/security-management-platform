<?php
// Q2 入口集扩展：artisan 命令（*Command::handle）入口
class PurgeCommand
{
    protected static ?string $signature = 'purge:old';

    public function handle()
    {
        $days = $_GET['days'] ?? '7';
        mysqli_query($link, "DELETE FROM logs WHERE created < NOW() - INTERVAL " . $days . " DAY");
    }
}
