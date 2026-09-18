<?php
// M-P1 动态方法名（未知字面量）：接收类型全部 public 方法候选（may 边）
class Job
{
    public function exec($payload)
    {
        file_put_contents('/tmp/out', $payload);
    }
}

function run()
{
    $job = new Job();
    $m = $_SERVER['HTTP_X_M'] ?? 'exec';
    $job->$m($_POST['payload'] ?? '');
}
