<?php
class ParentRegistry
{
    public static $value;

    public static function flush()
    {
        file_put_contents('/tmp/parent.log', self::$value);
    }
}

class ChildRegistry extends ParentRegistry
{
    public static function store($value)
    {
        parent::$value = $value;
    }
}

function parent_static_entry()
{
    ChildRegistry::store($_GET['value'] ?? '');
    ParentRegistry::flush();
}
