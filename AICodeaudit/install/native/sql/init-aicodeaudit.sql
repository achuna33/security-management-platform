-- AICodeaudit 本机 MySQL 初始化（裸机安装后执行一次）
-- 用法: mysql -u root -p < install/native/sql/init-aicodeaudit.sql
-- 或修改下方密码后执行

CREATE DATABASE IF NOT EXISTS aicodeaudit
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

-- 可选：专用账号（生产建议不用 root）
-- CREATE USER IF NOT EXISTS 'aicodeaudit'@'localhost' IDENTIFIED BY 'change_this_password';
-- GRANT ALL PRIVILEGES ON aicodeaudit.* TO 'aicodeaudit'@'localhost';
-- FLUSH PRIVILEGES;
