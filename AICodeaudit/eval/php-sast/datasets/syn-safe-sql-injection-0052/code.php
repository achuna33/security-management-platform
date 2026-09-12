<?php

class Goods52Controller
{
    public function store()
    {
        $raw = $request->input('name');
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $list = range(1, 5);
    
    }
}
