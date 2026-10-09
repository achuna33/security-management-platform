<?php
// buildadmin（项目 63）真实形态：extend/ba/Terminal.php —— 命令 key 来自白名单配置，
// extend 参数经 escapeshellarg 后 sprintf 拼入命令串（保守判定形态）。核心断言是
// 不可达性消失：入口链应含 Ajax::terminal（noNeedLogin=未认证入口）。
namespace extend\ba;

class Terminal
{
    public function exec(): void
    {
        $commandKey = request()->param('command');
        $commands = [
            'prettier' => ['cwd' => 'web', 'command' => 'npx prettier --write %s'],
        ];
        $command = $commands[$commandKey]['command'] ?? null;
        if (!$command) {
            return;
        }
        $args = request()->param('extend', '');
        $args = array_map('escapeshellarg', explode('~~', $args));
        array_unshift($args, $command);
        $command = call_user_func_array('sprintf', $args);
        $descriptors = [1 => ['pipe', 'w']];
        $process = proc_open($command, $descriptors, $pipes, 'web');
        if (is_resource($process)) {
            proc_close($process);
        }
    }
}
