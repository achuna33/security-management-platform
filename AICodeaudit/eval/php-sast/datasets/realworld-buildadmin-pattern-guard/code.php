<?php
// buildadmin（项目 63）真实形态：Config::edit 自定义后台入口 —— backend_entrance
// 先过 /^\/[a-zA-Z0-9]+$/ 锚定白名单守卫子句（$this->error 终止），再写入固定路径。
// 任务 303 曾误报任意文件写（AVUL-SAST-00015375/76），M1.2a 后守卫子句判净。
namespace app\admin\controller\routine;

class Config
{
    public function edit(): void
    {
        $all = $this->model->select();
        $data = $this->request->post();
        foreach ($all as $item) {
            if (!array_key_exists($item->name, $data)) {
                continue;
            }
            if ($item->name == 'backend_entrance') {
                $backendEntrance = get_sys_config('backend_entrance');
                if ($backendEntrance == $data[$item->name]) {
                    continue;
                }
                if (!preg_match('/^\/[a-zA-Z0-9]+$/', $data[$item->name])) {
                    $this->error('Backend entrance rule');
                }
                $adminBaseFilePath = root_path() . 'web/src/router/static/adminBase.ts';
                $adminBaseContent = @file_get_contents($adminBaseFilePath);
                $adminBaseContent = str_replace(
                    "export const adminBaseRoutePath = '$backendEntrance'",
                    "export const adminBaseRoutePath = '{$data[$item->name]}'",
                    $adminBaseContent
                );
                @file_put_contents($adminBaseFilePath, $adminBaseContent);

                $newBackendEntrance = ltrim($data[$item->name], '/');
                $newBackendEntranceFile = public_path() . $newBackendEntrance . '.php';
                @file_put_contents($newBackendEntranceFile, 'stub');
            }
        }
    }
}
