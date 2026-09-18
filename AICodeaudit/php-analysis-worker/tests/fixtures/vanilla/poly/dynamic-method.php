<?php
// M-P1 动态方法名（字面量已知）：$obj->$m() 精确解析
class Task
{
    public function run($cmd)
    {
        system('echo ' . $cmd);
    }
}

function run()
{
    $task = new Task();
    $method = 'run';
    $task->$method($_GET['cmd'] ?? '');
}
