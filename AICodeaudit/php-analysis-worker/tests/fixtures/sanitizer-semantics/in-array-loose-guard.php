<?php
// M1.2d 两参（松散）in_array 白名单守卫（15380 changeTerminalConfig 形态）：
// 白名单为全非数字字符串字面量——PHP8 字符串松散比较等价严格，守卫后写入固定路径不得 PROVEN
namespace extend\ba;

class Terminal
{
    public static function changeTerminalConfig($config = []): bool
    {
        $oldPackageManager = \think\facade\Config::get('terminal.npm_package_manager');
        $newPackageManager = request()->post('manager', $config['manager'] ?? $oldPackageManager);

        if (!in_array($newPackageManager, ['npm', 'cnpm', 'pnpm', 'yarn', 'ni', 'none'])) {
            return false;
        }

        $buildConfigFile = config_path() . 'terminal.php';
        $buildConfigContent = @file_get_contents($buildConfigFile);
        $buildConfigContent = preg_replace(
            "/'npm_package_manager'\\$1=>\\$2'$oldPackageManager'/",
            "'npm_package_manager'\$1=>\$2'$newPackageManager'",
            $buildConfigContent
        );
        return (bool) @file_put_contents($buildConfigFile, $buildConfigContent);
    }
}
