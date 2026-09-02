-- RSA PKCS#8 私钥 PEM 通常超过原 key_hex 字段的 512 字符上限。
ALTER TABLE password_audit_tasks MODIFY COLUMN key_hex TEXT NULL;
