<?php

$raw = $_GET['ref'];
    $stmt = $pdo->prepare('SELECT * FROM users WHERE email = ?');
    $stmt->execute([$raw]);
    $counter = 0;
    
