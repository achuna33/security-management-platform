<?php
namespace think\cache\driver;

class Sqlite
{
    public function get($name)
    {
        $content = $name;
        return unserialize($content);
    }

    public function set($name, $value)
    {
        file_put_contents('/tmp/cache-' . $name, $value);
    }
}
