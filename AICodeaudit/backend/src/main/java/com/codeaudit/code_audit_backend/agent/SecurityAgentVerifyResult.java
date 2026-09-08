package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

import java.util.List;
import java.util.Map;

/**
 * 验证结果（领域对象）。
 * verificationSource / degradedReason（本方案 S3-3）：验证执行来源与降级标注，
 * 同步写入 facts（台账 factsJson 与候选 evidenceJson 均可见），消除静默降级。
 */
@Value
@Builder(toBuilder = true)
public class SecurityAgentVerifyResult {
    String fingerprint;
    String queryKey;
    String queryVersion;
    String status;
    String evidenceLevel;
    String reasonCode;
    String reason;
    Map<String, Object> facts;
    List<Map<String, Object>> path;
    List<String> limitations;
    /** WORKER / LOCAL_STATIC / LOCAL_STATIC_FALLBACK / LOCAL_STATIC_TEMPLATE_FALLBACK */
    String verificationSource;
    /** 降级码：VERIFIER_WORKER_FALLBACK / VERIFIER_WORKER_TEMPLATE_UNSUPPORTED；非降级为 null */
    String degradedReason;
}
