<?php

function dispatch_43()
{
    $raw = $_REQUEST['key'];
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $list = range(1, 5);
    
}
