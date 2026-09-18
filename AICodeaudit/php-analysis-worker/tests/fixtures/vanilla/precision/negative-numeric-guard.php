<?php
// `!is_numeric` 是拒绝分支，不应把 then 当成数字化输入。
function reject_non_numeric()
{
    $raw = $_GET['raw'] ?? '';
    if (!is_numeric($raw)) {
        mysqli_query($db, 'SELECT * FROM users WHERE id = ' . $raw);
    }
}
