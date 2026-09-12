<?php

class User44Controller
{
    public function store()
    {
        $raw = $request->input('uid');
    $stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');
    $stmt->execute([$raw]);
    unset($unused);
    
    }
}
