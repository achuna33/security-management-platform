package com.audit.dto;

import lombok.Data;

@Data
public class MailConfigDto {
    private Long id;
    private Boolean enabled;
    private String host;
    private Integer port;
    private String username;
    /** 留空表示不修改已有密码；API 返回时始终为空 */
    private String password;
    private Boolean passwordConfigured;
    private Boolean sslEnabled;
    private Boolean starttlsEnabled;
    private String overdueReminderCron;
    private Boolean dingtalkEnabled;
    private String dingtalkWebhookUrl;
    /** 留空表示不修改已有钉钉签名密钥；API 返回时始终为空 */
    private String dingtalkSecret;
    private Boolean dingtalkSecretConfigured;
    private Boolean dingtalkAtAll;
    /** 多个手机号使用英文逗号分隔，用于机器人消息 @ 提醒 */
    private String dingtalkAtMobiles;
}
