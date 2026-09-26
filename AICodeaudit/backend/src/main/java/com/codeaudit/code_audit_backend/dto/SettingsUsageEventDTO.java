package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * 设置域使用埋点事件（前端 settingsUsage.ts fire-and-forget 上报）。
 * 仅接收枚举化小字段；操作者由服务端从 SecurityContext 解析，
 * 不接受客户端透传的 endpoint / 密钥类内容（红线：Key 不出明文）。
 */
@Data
public class SettingsUsageEventDTO {

    /** SETTINGS_PANEL_VIEW | SETTINGS_ACTION，服务端白名单校验 */
    private String eventType;

    /** 设置面板 key（如 ai-providers），落 ai_audit_logs.scene */
    private String scene;

    /** 操作类型（save/test/toggle/...），仅 SETTINGS_ACTION 使用 */
    private String action;

    /** success | failed，缺省 success */
    private String result;

    /** 访问来源（settings-nav / deep-link） */
    private String source;
}
