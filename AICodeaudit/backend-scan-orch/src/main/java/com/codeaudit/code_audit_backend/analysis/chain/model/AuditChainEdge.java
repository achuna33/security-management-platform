package com.codeaudit.code_audit_backend.analysis.chain.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 调用链的一条边：from → to。边类型与来源是注解（不参与链身份），
 * 证据参与 S4 的边级守门复验。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AuditChainEdge {

    private MethodRef from;

    private MethodRef to;

    private ChainEdgeKind kind;

    private EdgeOrigin origin;

    /** 边证据（SAST_SEEDED 可为规则内证，LLM_PROPOSED 必填）。 */
    private EvidenceRef evidence;
}
