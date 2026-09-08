package com.codeaudit.aiauditworker.model;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;

import java.util.List;

/**
 * ai-audit 契约（contractVersion=ai-audit-1，方案 S4-4a）：
 * backend → worker 的 CLI 执行提交载荷。
 * cliArgs 为模板数组，{project}/{target}/{out}/{playbook} 由 worker 解析；
 * playbookContent 内联下发（AiMemDocumentStore.materializePlaybook 产物），worker 落盘为 {playbook} 文件。
 */
public record AiAuditRunRequest(
        @NotBlank String analysisRunId,
        Long projectId,
        @NotBlank String artifactPath,
        @NotBlank String cliCommand,
        @NotEmpty List<String> cliArgs,
        String playbookContent,
        Integer timeoutSeconds) {
}
