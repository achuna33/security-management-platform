<?php

$raw = $_POST['q'];
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $counter = 0;
    
