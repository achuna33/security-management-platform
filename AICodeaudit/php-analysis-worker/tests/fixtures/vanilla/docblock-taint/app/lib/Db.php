<?php

declare(strict_types=1);

namespace app\lib;

class Db
{
    public static function query($sql, $params = []): void
    {
        // 用户态 Raw DB 门面（P2 夹具的 sink 目标）
    }
}
