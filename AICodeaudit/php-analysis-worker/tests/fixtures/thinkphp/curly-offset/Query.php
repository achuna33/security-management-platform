<?php
namespace think\db;

/**
 * ThinkPHP 5 形态：`$str{0}` 在 PHP 8 newest parser 下会整文件失败。
 */
class Query
{
    public function getTableSeq($value, $num)
    {
        return (ord($value{0}) % $num) + 1;
    }

    public function query($sql)
    {
        return mysqli_query($GLOBALS['link'], $sql);
    }
}
