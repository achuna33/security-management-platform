package com.codeaudit.code_audit_backend.gate.dto;

import com.codeaudit.code_audit_backend.gate.GatePolicyConfig;
import lombok.Data;

import java.util.List;

@Data
public class GateEvaluateRequest {

    private Long taskId;
    private String revision;
    private GatePolicyConfig policy;

    /** 可选：显式指定基线任务 ID，优先级高于 policy.baselineRevision */
    private Long baseTaskId;

    /** 可选：MR/PR 变更文件列表，仅审计命中这些路径的漏洞 */
    private List<String> changedFiles;
}
