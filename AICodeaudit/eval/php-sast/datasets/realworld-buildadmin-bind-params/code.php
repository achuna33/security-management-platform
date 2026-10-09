<?php
// buildadmin（项目 63）真实形态：TableManager::getTableColumns —— information_schema
// 双参数绑定查询。任务 303 曾误报 SQL 注入（污点流入绑定参数数组），M1.1 后绑定位
// 只产 SANITIZED 证据行。末行保留一处真实拼接注入（getTablePk 形态）作为正向对照。
namespace extend\ba;

class TableManager
{
    public static function getTableColumns($table, $onlyCleanComment = false, $connection = null)
    {
        $table = self::tableName($table, true, $connection);
        $config = self::getConnectionConfig($connection);
        $sql = 'SELECT * FROM `information_schema`.`columns` '
            . 'WHERE TABLE_SCHEMA = ? AND table_name = ? ORDER BY ORDINAL_POSITION';
        $columnList = \think\facade\Db::connect($connection)->query($sql, [$config['database'], $table]);
        return $columnList;
    }

    public static function tableName($table, $fullName = true, $connection = null)
    {
        return $table;
    }

    public static function getConnectionConfig($connection = null)
    {
        return ['database' => 'buildadmin_com'];
    }
}

$table = request()->param('table');
$connection = request()->param('connection', 'default');
\extend\ba\TableManager::getTableColumns($table, false, $connection);

// 正向对照：标识符直接拼接（真实注入面，必须 PROVEN）
$id = request()->param('id');
\think\facade\Db::query('SELECT * FROM t WHERE id = ' . $id);
