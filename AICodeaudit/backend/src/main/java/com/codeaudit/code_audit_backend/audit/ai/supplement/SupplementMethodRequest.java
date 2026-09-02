package com.codeaudit.code_audit_backend.audit.ai.supplement;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

@Data
@Builder
public class SupplementMethodRequest {
    private Long projectId;
    private Long defectId;
    private Long pathId;
    private String pathKeyHash;
    private String reason;
    /** 优先使用；与 legacyMethod 合并 */
    @Builder.Default
    private List<String> requestedMethods = new ArrayList<>();
    /** 兼容旧协议单字段 method */
    private String legacyMethod;
    /** 本会话已补发过的签名（会被就地更新） */
    @Builder.Default
    private Set<String> alreadySupplemented = new LinkedHashSet<>();
}
