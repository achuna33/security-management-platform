<?php
namespace think;

class Loader
{
    protected static function getModuleAndClass($name, $layer, $appendSuffix)
    {
        if (false !== strpos($name, '\\')) {
            $class = $name;
        } else {
            $class = $name;
        }
        return ['', $class];
    }
}
