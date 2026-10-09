<?php

use think\facade\Route;

// ThinkPHP 斜杠形态 action（应用/控制器/方法）：此前按 '@' 切分失败不产入口
Route::get('/lab', 'index/LabSvc/run');
