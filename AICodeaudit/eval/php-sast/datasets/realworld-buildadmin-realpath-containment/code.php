<?php
// buildadmin（项目 63）真实形态：Crud::delete —— 删除 CRUD 生成文件前的
// realpath + 允许根目录包含检查（.. 段拒绝 + str_starts_with 白名单根）。
// 任务 303 曾误报任意文件删除（AVUL-SAST-00015373），M1.2b 后包含检查判净。
function deleteGenerated(array $files, array $allowRoots): void
{
    foreach ($files as $file) {
        foreach (explode(DIRECTORY_SEPARATOR, $file) as $segment) {
            if ($segment === '..') {
                throw new RuntimeException('File path is not allowed');
            }
        }
        $realFile = realpath($file);
        if ($realFile !== false) {
            $allowed = false;
            foreach ($allowRoots as $realRoot) {
                if ($realRoot !== false && ($realFile == $realRoot
                    || str_starts_with($realFile, $realRoot . DIRECTORY_SEPARATOR))) {
                    $allowed = true;
                    break;
                }
            }
            if (!$allowed) {
                throw new RuntimeException('File path is not allowed');
            }
        }
        if (file_exists($file)) {
            unlink($file);
        }
    }
}

$webViewsDir = request()->param('dir');
deleteGenerated([$webViewsDir . '/index.vue'], [realpath(root_path() . 'app')]);
