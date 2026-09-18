package com.codeaudit.code_audit_backend.analysis.worker;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * PHP worker-v2 {@code GET /worker/v2/capabilities} 成功响应
 * （wire 与 contracts/worker-v2/schema/capabilities-response.schema.json 对齐）。
 */
@Data
public class WorkerCapabilitiesResponse {

    private String contractVersion;
    private String engine;
    private String language;
    /** 结构化审计方言；禁止携带 languageSpec 全文。 */
    private AuditDialectWire auditDialect;
    private List<Capability> capabilities = new ArrayList<Capability>();

    @Data
    public static class Capability {
        private String id;
        private String method;
        private String path;
        private Boolean sync;
    }

    @Data
    public static class AuditDialectWire {
        private String language;
        private String engine;
        private String engineVersion;
        private String signatureDialect;
        private String supplementFence;
        private String logicalIdPrefix;
    }

    public boolean hasCapability(String capabilityId) {
        if (capabilityId == null || capabilities == null) {
            return false;
        }
        for (Capability capability : capabilities) {
            if (capability != null && capabilityId.equals(capability.getId())) {
                return true;
            }
        }
        return false;
    }
}
