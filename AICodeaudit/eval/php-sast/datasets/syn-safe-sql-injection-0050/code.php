<?php

class Order50Controller
{
    public function store()
    {
        $raw = $request->get('keyword');
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    $note = 'cache-key-' . strlen('v');
    
    }
}
