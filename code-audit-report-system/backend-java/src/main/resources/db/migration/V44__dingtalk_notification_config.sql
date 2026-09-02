ALTER TABLE mail_config
    ADD COLUMN dingtalk_enabled TINYINT(1) NOT NULL DEFAULT 0 COMMENT '是否启用钉钉机器人通知',
    ADD COLUMN dingtalk_webhook_url VARCHAR(1024) NULL COMMENT '钉钉机器人 Webhook 地址',
    ADD COLUMN dingtalk_secret VARCHAR(255) NULL COMMENT '钉钉机器人加签密钥',
    ADD COLUMN dingtalk_at_all TINYINT(1) NOT NULL DEFAULT 0 COMMENT '钉钉通知是否 @ 所有人',
    ADD COLUMN dingtalk_at_mobiles VARCHAR(512) NULL COMMENT '钉钉通知 @ 手机号，英文逗号分隔';

UPDATE permissions
SET name = '通知配置'
WHERE code = 'mail-config';

UPDATE permissions
SET name = '管理通知配置'
WHERE code = 'mail-config-manage';
