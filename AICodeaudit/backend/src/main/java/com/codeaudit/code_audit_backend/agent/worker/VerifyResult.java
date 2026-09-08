package com.codeaudit.code_audit_backend.agent.worker;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;
import java.util.Map;

/**
 * security-agent verify 契约：验证结果（VERIFIED / DISPROVED / INCONCLUSIVE 三态）。
 * 与领域对象 {@code SecurityAgentVerifyResult} 分离：本类只关心 wire 形态。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class VerifyResult {
    private String fingerprint;
    private String queryKey;
    private String queryVersion;
    private String status;
    private String evidenceLevel;
    private String reasonCode;
    private String reason;
    private Map<String, Object> facts;
    private List<Map<String, Object>> path;
    private List<String> limitations;
}
