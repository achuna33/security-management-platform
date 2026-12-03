package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.Map;

/** 最小埋点事件的上报体（POST /api/usage-events，TODO-240）：只记类型与 id，不带漏洞内容。 */
@Data
public class UsageEventRequest {

    /** 事件类型，必须匹配 ^[a-z][a-z0-9_]{0,63}$ */
    private String type;
    private Long projectId;
    private Long taskId;
    private Long findingId;
    /** 附加属性（键值对；序列化超过 4096 字符整体丢弃，只留类型） */
    private Map<String, Object> props;
}
