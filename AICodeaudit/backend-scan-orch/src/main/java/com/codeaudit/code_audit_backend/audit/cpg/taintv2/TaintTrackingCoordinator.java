package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.List;
import java.util.Map;

/**
 * 污点追踪统一入口。
 *
 * <p>历史上有 V1（StainTrackingEngine）与 V2（StainTrackingEngineV2）两代引擎按
 * {@code audit.taint-tracking.version} 切换；2026-09 整合后 V1 已删除，V2 为唯一引擎，
 * 旧配置项不再生效。</p>
 */
@Component
@RequiredArgsConstructor
public class TaintTrackingCoordinator {

    private final StainTrackingEngineV2 stainTrackingEngineV2;

    public Map<String, Boolean> parse(int projectId, Map<Long, List<Map<String, Object>>> relationships)
            throws IOException {
        return parseDetailed(projectId, relationships).getLegacyVerdicts();
    }

    public TaintTrackingReport parseDetailed(int projectId,
                                             Map<Long, List<Map<String, Object>>> relationships)
            throws IOException {
        return stainTrackingEngineV2.parseDetailed(projectId, relationships);
    }

    /** P0/TODO-147：带链级进度回调的版本（listener 可空）。 */
    public TaintTrackingReport parseDetailed(int projectId,
                                             Map<Long, List<Map<String, Object>>> relationships,
                                             com.codeaudit.code_audit_backend.audit.cpg.taint.TaintChainParallelExecutor.ChainProgressListener progressListener)
            throws IOException {
        return stainTrackingEngineV2.parseDetailed(projectId, relationships, progressListener);
    }

    public Map<String, Object> diagnoseChain(int projectId, List<String> chainLogicalIds) throws IOException {
        return stainTrackingEngineV2.diagnoseChain(projectId, chainLogicalIds);
    }
}
