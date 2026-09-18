<?php
// Q2 __get/__set 魔术属性语义验证：接收者污点透传（receiver 粗粒度）
class Bag
{
    public function __get($name)
    {
        return $name;
    }
    public function __set($name, $value) {}
}
function run($bag)
{
    $bag->note = $_GET['note'] ?? '';
    echo $bag->note; // __set/__get 经接收者污点透传命中 XSS
}
