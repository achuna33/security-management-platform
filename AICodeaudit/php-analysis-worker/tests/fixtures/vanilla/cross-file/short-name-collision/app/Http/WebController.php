<?php

namespace App\Http;

use App\Repo\GapRepo;

/** 与 App\Legacy\GapRepo 短名碰撞；须靠 use 导入解析到 Repo 侧。 */
class WebController
{
    public function store()
    {
        $raw = $_GET['q'];
        return GapRepo::persist($raw);
    }
}
