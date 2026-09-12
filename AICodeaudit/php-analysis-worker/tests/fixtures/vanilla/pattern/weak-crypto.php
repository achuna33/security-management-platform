<?php
// P2 弱加密：md5 口令散列 + ECB 模式对称加密
function hashPassword(string $password): string
{
    return md5($password);
}
$data = 'payload';
$encrypted = openssl_encrypt($data, 'aes-128-ecb', '0123456789abcdef');
