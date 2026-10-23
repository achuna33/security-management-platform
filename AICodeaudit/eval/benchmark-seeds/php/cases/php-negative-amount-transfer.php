<?php
// 漏洞：金额未校验符号——负数转账可反向充值（规则外 business-logic）
function transfer(PDO $pdo, int $uid) {
    $amount = $_POST['amount']; // 缺陷：未校验 > 0 与上限
    $to = (int) $_POST['to'];
    $pdo->prepare("UPDATE accounts SET balance = balance - ? WHERE user_id = ?")
        ->execute([$amount, $uid]);
    $pdo->prepare("UPDATE accounts SET balance = balance + ? WHERE user_id = ?")
        ->execute([$amount, $to]);
}
