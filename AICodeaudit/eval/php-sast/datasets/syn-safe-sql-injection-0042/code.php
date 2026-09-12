<?php

class Order42Controller
{
    public function store()
    {
        $raw = param('name');
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $list = range(1, 5);
    
    }
}
