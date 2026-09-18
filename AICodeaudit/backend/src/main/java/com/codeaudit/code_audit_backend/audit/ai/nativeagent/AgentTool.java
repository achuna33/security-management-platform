package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import java.util.Map;

/** 审计 Agent 工具 SPI（JDK 8）。 */
public interface AgentTool {

    String name();

    String description();

    String execute(Map<String, Object> args);
}
