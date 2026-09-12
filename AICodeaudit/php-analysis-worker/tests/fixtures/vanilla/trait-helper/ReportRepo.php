<?php

namespace App\Support;

class ReportRepo
{
    use SqlHelper;

    public function build($name)
    {
        $name = $_GET['name'];
        $sql = 'SELECT * FROM report WHERE name=' . $name;
        return $this->runRaw($sql);
    }
}
