<?php
// 漏洞：越权——编辑文章未校验作者归属（规则外 business-logic）
function editPost(PDO $pdo, int $uid) {
    $postId = (int) $_POST['id'];
    // 缺陷：UPDATE 无 author_id = ? 条件，可改任意人的文章
    $stmt = $pdo->prepare("UPDATE posts SET title = ?, body = ? WHERE id = ?");
    $stmt->execute([$_POST['title'], $_POST['body'], $postId]);
}
