<?php

$raw = $_COOKIE['ref'];
    $stmt = $pdo->prepare('SELECT * FROM users WHERE email = ?');
    $stmt->execute([$raw]);
    $list = range(1, 5);
    
