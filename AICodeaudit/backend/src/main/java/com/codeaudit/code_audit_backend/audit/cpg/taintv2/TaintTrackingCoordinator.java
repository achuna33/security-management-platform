package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.audit.cpg.StainTrackingEngine;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 污点追踪统一入口：按配置在方案 1 / 方案 2 之间切换。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class TaintTrackingCoordinator {

    private final TaintTrackingProperties properties;
    private final StainTrackingEngine stainTrackingEngineV1;
    private final StainTrackingEngineV2 stainTrackingEngineV2;

    public Map<String, Boolean> parse(int projectId, Map<Long, List<Map<String, Object>>> relationships)
            throws IOException {
        return parseDetailed(projectId, relationships).getLegacyVerdicts();
    }

    public TaintTrackingReport parseDetailed(int projectId,
                                             Map<Long, List<Map<String, Object>>> relationships)
            throws IOException {
        TaintTrackingVersion version = properties.resolvedVersion();
        log.info("audit.taint-tracking.version={}", version);
        if (version == TaintTrackingVersion.V2) {
            return stainTrackingEngineV2.parseDetailed(projectId, relationships);
        }
        return stainTrackingEngineV1.parseDetailed(projectId, relationships);
    }

    public TaintTrackingVersion activeVersion() {
        return properties.resolvedVersion();
    }

    public Map<String, Object> diagnoseChain(int projectId, List<String> chainLogicalIds) throws IOException {
        TaintTrackingVersion version = properties.resolvedVersion();
        if (version == TaintTrackingVersion.V2) {
            return stainTrackingEngineV2.diagnoseChain(projectId, chainLogicalIds);
        }
        Map<String, Object> diagnostics = new HashMap<String, Object>();
        diagnostics.put("status", "UNSUPPORTED_VERSION");
        diagnostics.put("version", version.name());
        diagnostics.put("message", "污点逐跳诊断当前仅支持 V2 引擎。");
        return diagnostics;
    }
}
