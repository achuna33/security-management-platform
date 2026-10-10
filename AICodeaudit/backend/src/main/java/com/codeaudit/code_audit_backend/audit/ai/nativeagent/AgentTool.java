package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.alibaba.fastjson2.JSONObject;

import java.util.Map;

/** 审计 Agent 工具 SPI（JDK 8）。 */
public interface AgentTool {

    String name();

    String description();

    /**
     * 参数 JSON Schema 片段（function-call 声明面）；null → 无参工具。
     * S9 Phase B 补强：工具应声明自身参数，避免模型侧看到空 properties 裸调。
     */
    default JSONObject parametersSchema() {
        return null;
    }

    String execute(Map<String, Object> args);
}
