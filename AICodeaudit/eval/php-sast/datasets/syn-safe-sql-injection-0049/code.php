<?php

$raw = $_COOKIE['uid'];
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $list = range(1, 5);
    
