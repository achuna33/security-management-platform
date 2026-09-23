<?php

/**
 * TODO-066 S2：A↔B include 环——同链去重 + 深度帽，不得死循环。
 */
function runCycle()
{
    $payload = $_GET['p'];
    include __DIR__ . '/cycle-b.php';
}
runCycle();
