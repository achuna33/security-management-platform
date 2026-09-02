package com.codeaudit.code_audit_backend.audit.ai.supplement;

import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 旁路补码会话：绑定 finding 与已补签名；建设期仅新路径使用。
 */
@Data
@Builder
public class AuditSupplementSession {
    private String tokenId;
    private Long projectId;
    private Long defectId;
    private Long pathId;
    private String pathKeyHash;
    private Long systemId;
    /** 签发时写入 HMAC 的原始过期时间，滑动续期后保持不变用于签名校验。 */
    private long issuedExpEpochMs;
    /** 当前有效过期时间；补码持续命中时会滑动后移（不超过签发时刻 + 24h）。 */
    private long expiresAtEpochMs;
    @Builder.Default
    private Set<String> supplementedSignatures = new LinkedHashSet<>();
}
