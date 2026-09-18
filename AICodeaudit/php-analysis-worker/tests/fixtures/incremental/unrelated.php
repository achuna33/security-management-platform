<?php
// 增量等价：未变更无关文件（增量模式不应产出其 findings）
function standalone()
{
    $y = $_GET['y'] ?? '';
    echo $y;
}
