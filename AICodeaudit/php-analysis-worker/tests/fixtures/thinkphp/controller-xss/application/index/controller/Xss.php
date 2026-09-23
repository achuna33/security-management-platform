<?php
namespace app\index\controller;

class Xss
{
    public function reflect()
    {
        $q = input('get.q', '');
        $html = '<p>search: ' . $q . '</p>';
        return $html;
    }

    public function safe()
    {
        $q = input('get.q', '');
        $html = '<p>search: ' . htmlspecialchars($q, ENT_QUOTES, 'UTF-8') . '</p>';
        return $html;
    }

    public function json()
    {
        $q = input('get.q', '');
        return json_encode(['q' => $q]);
    }
}
