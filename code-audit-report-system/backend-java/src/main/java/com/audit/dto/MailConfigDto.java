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
}
