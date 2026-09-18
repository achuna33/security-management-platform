<?php
// 闭包形参无污点（调用点不可知）：体内 sink 不应命中
$map = function ($sql) {
    mysqli_query($link, $sql);
};
