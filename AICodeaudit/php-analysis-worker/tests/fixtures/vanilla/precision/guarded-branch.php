<?php
// Q2 路径敏感净化：is_int 守卫分支内清 sql 档（不报），分支外仍报
function guarded()
{
    $raw = $_GET['raw'] ?? '0';
    if (is_int($raw)) {
        mysqli_query($link, 'SELECT * FROM t WHERE id = ' . $raw); // 守卫内：不报
    }
    mysqli_query($link, 'SELECT * FROM t WHERE v = ' . $raw); // 守卫外：仍报
}
