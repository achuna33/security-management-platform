<?php
// M-P2 CodeIgniter4：$this->request->getPost（Source）+ db->query（Sink）
namespace App\Controllers;

class Demo extends BaseController
{
    public function index()
    {
        $kw = $this->request->getPost('kw');
        return $this->db->query('SELECT * FROM t WHERE v = ' . $kw)->getResult();
    }
}
