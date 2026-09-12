<?php

class Account54Controller
{
    public function store()
    {
        $raw = $request->query('keyword');
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $list = range(1, 5);
    
    }
}
