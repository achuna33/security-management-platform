<?php

namespace App\Http;

use function App\Util\runSql;

class ReportController
{
    public function show()
    {
        $q = $_GET['q'];
        return runSql($q);
    }
}
