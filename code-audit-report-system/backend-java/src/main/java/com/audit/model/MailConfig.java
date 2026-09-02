package com.audit.model;

import lombok.Data;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "mail_config")
public class MailConfig {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Boolean enabled = false;

    @Column(length = 255)
    private String host;

    @Column(nullable = false)
    private Integer port = 465;

    @Column(length = 255)
    private String username;

    @Column(length = 255)
    private String password;

    @Column(name = "ssl_enabled", nullable = false)
    private Boolean sslEnabled = true;

    @Column(name = "starttls_enabled", nullable = false)
    private Boolean starttlsEnabled = false;

    @Column(name = "overdue_reminder_cron", nullable = false, length = 64)
    private String overdueReminderCron = "0 0 9 * * ?";

    @Column(name = "dingtalk_enabled", nullable = false)
    private Boolean dingtalkEnabled = false;

    @Column(name = "dingtalk_webhook_url", length = 1024)
    private String dingtalkWebhookUrl;

    @Column(name = "dingtalk_secret", length = 255)
    private String dingtalkSecret;

    @Column(name = "dingtalk_at_all", nullable = false)
    private Boolean dingtalkAtAll = false;

    @Column(name = "dingtalk_at_mobiles", length = 512)
    private String dingtalkAtMobiles;

    @Column(name = "created_at")
    private Date createdAt;

    @Column(name = "updated_at")
    private Date updatedAt;
}
