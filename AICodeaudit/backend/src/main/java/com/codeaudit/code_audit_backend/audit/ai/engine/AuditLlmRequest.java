package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.alibaba.fastjson2.JSONArray;
import lombok.Builder;
import lombok.Data;

import java.util.List;

/** 技能引擎直连 LLM 的流式请求。 */
@Data
@Builder
public class AuditLlmRequest {

    /** 已回放的对话历史 + 本轮 user 消息（最后一条） */
    private List<AuditLlmMessage> messages;

    /** OpenAI 兼容 tools；为空则不声明函数调用。 */
    private JSONArray tools;

    private String model;

    private Double temperature;

    /** Anthropic 协议必填；缺省由客户端按协议默认填充 */
    private Integer maxTokens;

    /** 总超时秒数（超时即断流） */
    private int timeoutSeconds;

    /** 连接目标（协议相关，由配置解析） */
    private String endpoint;

    /** Bearer / x-api-key 凭据 */
    private String apiKey;

    /** 触发本请求的用户标识（日志/配额归因） */
    private String userId;
}
