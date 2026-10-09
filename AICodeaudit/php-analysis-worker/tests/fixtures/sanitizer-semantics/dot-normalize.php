<?php
// M1.2c 点号归一净化（15378 Helper.writeFile 形态）：
// parseNameData 内 str_replace(['.','/','\\','_'], '/', $table) —— '..' 穿越不可能存活，
// 归一后的路径段写入文件不得 PROVEN（跨方法数组返回形态）
namespace app\admin\library\crud;

class Helper
{
    public static function parseNameData($app, $table, $type): array
    {
        $table = str_replace(['.', '/', '\\', '_'], '/', $table);
        $pathArr = explode('/', $table);
        $lastName = ucfirst(array_pop($pathArr));
        $appDir = '/var/www/app/' . $app . '/';
        $parseFile = $appDir . $type . '/' . implode('/', array_map('strtolower', $pathArr)) . '/' . $lastName . '.php';
        return ['parseFile' => $parseFile, 'lastName' => $lastName];
    }

    public static function writeFile($path, $content): bool|int
    {
        return file_put_contents($path, $content);
    }
}

namespace app\admin\controller\crud;

class Crud
{
    public function generate(): void
    {
        $table = request()->post('table');
        $validateFile = \app\admin\library\crud\Helper::parseNameData('admin', $table, 'validate');
        \app\admin\library\crud\Helper::writeFile($validateFile['parseFile'], '<?php class X {}');
    }
}
