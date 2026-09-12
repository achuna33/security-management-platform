<?php

class Post41Controller
{
    public function store()
    {
        $raw = input('uid');
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $counter = 0;
    
    }
}
