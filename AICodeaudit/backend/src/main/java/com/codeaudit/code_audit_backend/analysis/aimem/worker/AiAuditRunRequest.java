package com.codeaudit.code_audit_backend.analysis.aimem.worker;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * ai-audit 契约（contractVersion=ai-audit-1，方案 S4-4a）：backend → worker 的 CLI 执行提交载荷。
 * golden fixtures 见 contracts/worker-v1/ai-audit/。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AiAuditRunRequest {
    private String analysisRunId;
    private Long projectId;
    private String artifactPath;
    private String cliCommand;
    private List<String> cliArgs;
    private String playbookContent;
    private Integer timeoutSeconds;
}
