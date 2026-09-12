<?php

class Goods203Controller
{
    public function store()
    {
        $raw = $request->get('q');
    $stmt = $pdo->prepare('SELECT * FROM users WHERE email = ?');
    $stmt->execute([$raw]);
    $counter = 0;
    
    }
}
