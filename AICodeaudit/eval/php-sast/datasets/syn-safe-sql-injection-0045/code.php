<?php

class Goods45Controller
{
    public function store()
    {
        $raw = param('q');
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    unset($unused);
    
    }
}
