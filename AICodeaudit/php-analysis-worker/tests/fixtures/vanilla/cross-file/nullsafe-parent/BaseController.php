<?php
namespace App\Controller;

class BaseController
{
    public function runQuery($q)
    {
        system('grep ' . $q . ' /var/log/app.log');
    }
}
