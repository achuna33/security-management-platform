CREATE TABLE IF NOT EXISTS mail_config (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    enabled TINYINT(1) NOT NULL DEFAULT 0,
    host VARCHAR(255) NULL,
    port INT NOT NULL DEFAULT 465,
    username VARCHAR(255) NULL,
    password VARCHAR(255) NULL,
    ssl_enabled TINYINT(1) NOT NULL DEFAULT 1,
    starttls_enabled TINYINT(1) NOT NULL DEFAULT 0,
    overdue_reminder_cron VARCHAR(64) NOT NULL DEFAULT '0 0 9 * * ?',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='平台邮件 SMTP 配置';

INSERT INTO mail_config (enabled, host, port, ssl_enabled, starttls_enabled, overdue_reminder_cron)
SELECT 0, 'smtp.163.com', 465, 1, 0, '0 0 9 * * ?'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM mail_config LIMIT 1);
