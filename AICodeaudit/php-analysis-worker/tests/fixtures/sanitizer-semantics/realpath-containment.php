<?php
// M1.2b realpath 包含检查守卫（buildadmin Crud::delete 同构形态）：
// $real = realpath($file) 后经 str_starts_with($real, $root . SEP) 包含检查，
// 通过后的 unlink($file) → SANITIZED（realpath-containment），不得 PROVEN
function deleteGenerated(array $allowRoots): void
{
    $file = $_GET['file'];
    $realFile = realpath($file);
    $allowed = false;
    if ($realFile !== false) {
        foreach ($allowRoots as $realRoot) {
            if ($realRoot !== false && ($realFile == $realRoot
                || str_starts_with($realFile, $realRoot . DIRECTORY_SEPARATOR))) {
                $allowed = true;
                break;
            }
        }
    }
    if (!$allowed) {
        throw new RuntimeException('File path is not allowed');
    }
    if (file_exists($file)) {
        unlink($file);
    }
}
