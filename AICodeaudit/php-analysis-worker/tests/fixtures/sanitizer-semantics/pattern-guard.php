<?php
// M1.2a preg_match 锚定白名单守卫：
// - 守卫子句形态（!preg_match + $this->error 终止）：行 10 的写入口在 if 之后，守卫持续生效 → SANITIZED
// - 正向分支形态：行 14 分支内写 → SANITIZED；行 16 分支外写 → 保持 PROVEN（守卫不外溢）
class ConfigController
{
    public function edit(): void
    {
        $entrance = $_GET['entrance'];
        if (!preg_match('/^\/[a-zA-Z0-9]+$/', $entrance)) {
            $this->error('Backend entrance rule');
        }
        file_put_contents('/tmp/admin-base.ts', 'export const p = ' . $entrance . "\n");

        $token = $_GET['token'];
        if (preg_match('/^[a-f0-9]{32}$/', $token)) {
            file_put_contents('/tmp/token.txt', $token);
        }
        file_put_contents('/tmp/token2.txt', $token);
    }

    public function error(string $msg): void
    {
        throw new RuntimeException($msg);
    }
}
