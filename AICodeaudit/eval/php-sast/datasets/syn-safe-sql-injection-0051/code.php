<?php

class Post51Controller
{
    public function store()
    {
        $raw = $request->input('name');
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $counter = 0;
    
    }
}
