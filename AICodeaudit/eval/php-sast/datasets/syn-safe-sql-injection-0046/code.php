<?php

$raw = $_COOKIE['ref'];
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    unset($unused);
    
