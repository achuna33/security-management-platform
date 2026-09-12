<?php

$raw = $_REQUEST['name'];
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $note = 'cache-key-' . strlen('v');
    
