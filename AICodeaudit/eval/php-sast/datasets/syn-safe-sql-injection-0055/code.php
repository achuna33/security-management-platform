<?php

$raw = $_COOKIE['id'];
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $counter = 0;
    
