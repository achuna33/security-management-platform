package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.graph.Neo4jAdjacencyProvider;
import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import com.codeaudit.code_audit_backend.analysis.chain.model.CoverageNote;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * SHADOW 观察器（TODO-153/PR-D，DC5）——只观测不注入：每缺陷（结论落库成功路径）执行一次
 * resolver(forceGraph=true)（含枚举+对拍，不受 chain-enum-source 限制），记
 * CHAIN_FUSION_SHADOW_OBSERVED；对拍 missing 同时记 CHAIN_ENUM_MISSING_SAST（排障用，
 * SHADOW 下不阻断）。不注入链段、不 repair、不落 verdict——结论零影响。
 * <p>
 * 护栏：仅 stored 链非空的缺陷；采样率（0~1）命中才观察；批内计数超上限跳过（不记事件）。
 * 计数器在批次开始时由编排器 {@link #resetBatch()} 重置（单实例串行批次口径）。
 */
@Slf4j
@Component
public class ChainFusionShadowObserver {

    @Autowired(required = false)
    private AuditChainStoreService auditChainStoreService;
    @Autowired(required = false)
    private Neo4jAdjacencyProvider graphAdjacencyProvider;
    @Autowired(required = false)
    private AiAuditLogService aiAuditLogService;

    private final AtomicInteger observedInBatch = new AtomicInteger();
    private final AtomicInteger missingTotal = new AtomicInteger();
    private final AtomicInteger boundedTotal = new AtomicInteger();
    private final AtomicInteger truncatedTotal = new AtomicInteger();

    /** 批次开始重置（编排器 BATCH_START 处调用）。 */
    public void resetBatch() {
        observedInBatch.set(0);
        missingTotal.set(0);
        boundedTotal.set(0);
        truncatedTotal.set(0);
    }

    /** 批末汇总（BATCH_COMPLETE detail.chainFusion）。 */
    public Map<String, Object> batchSummary(String mode) {
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("mode", mode);
        summary.put("defectsObserved", Integer.valueOf(observedInBatch.get()));
        summary.put("missingTotal", Integer.valueOf(missingTotal.get()));
        summary.put("boundedTotal", Integer.valueOf(boundedTotal.get()));
        summary.put("truncatedTotal", Integer.valueOf(truncatedTotal.get()));
        return summary;
    }

    /**
     * 观察（不抛异常；失败只 warn）。
     *
     * @param defectId    漏洞 id
     * @param projectId   项目 id（事件按项目抽屉过滤用）
     * @param enumSource  ai.audit.chain-enum-source（forceGraph 之下仅影响文案口径）
     * @param maxSinks    枚举 sink 护栏
     * @param sampleRate  采样率（0~1）
     * @param maxPerBatch 批内观察上限
     */
    public void observe(Long defectId, Long projectId, String enumSource, int maxSinks,
                        double sampleRate, int maxPerBatch) {
        try {
            if (auditChainStoreService == null || aiAuditLogService == null) {
                return;
            }
            List<AuditChain> stored = auditChainStoreService.findByVulnerabilityId(defectId);
            if (stored == null || stored.isEmpty()) {
                return; // 无存量链的缺陷不观察（零成本）
            }
            if (sampleRate <= 0.0
                    || (sampleRate < 1.0
                        && java.util.concurrent.ThreadLocalRandom.current().nextDouble() >= sampleRate)) {
                return; // 采样未命中：不记事件（DC5）
            }
            if (observedInBatch.incrementAndGet() > maxPerBatch) {
                observedInBatch.decrementAndGet();
                return; // 批内超限：不记事件（DC5）
            }
            long startedAt = System.currentTimeMillis();
            ChainExpectationResolver.ChainExpectation expectation = ChainExpectationResolver.resolve(
                    stored, graphAdjacencyProvider, enumSource, maxSinks, true);
            int missing = expectation.auditReport == null ? 0 : expectation.auditReport.missing.size();
            int identityUnresolved = expectation.auditReport == null ? 0
                    : expectation.auditReport.byReason.getOrDefault(
                            ChainEnumerationAuditor.IDENTITY_UNRESOLVED, Integer.valueOf(0)).intValue();
            int bounded = 0;
            for (AuditChain chain : expectation.all) {
                if (chain.getCoverage() != null
                        && CoverageNote.Status.BOUNDED.equals(chain.getCoverage().getStatus())) {
                    bounded++;
                }
            }
            boolean sinkTruncated = expectation.enumeration != null
                    && expectation.enumeration.sinkKeyTotal > expectation.enumeration.sinkKeysRequested.size();
            missingTotal.addAndGet(missing);
            boundedTotal.addAndGet(bounded);
            if (sinkTruncated) {
                truncatedTotal.incrementAndGet();
            }

            Map<String, Object> details = new LinkedHashMap<String, Object>();
            details.put("mode", "SHADOW");
            details.put("stored", Integer.valueOf(stored.size()));
            details.put("expected", Integer.valueOf(expectation.all.size()));
            details.put("source", expectation.source);
            details.put("degraded", expectation.degradeReason);
            details.put("missing", Integer.valueOf(missing));
            details.put("bounded", Integer.valueOf(bounded));
            details.put("sinkTruncated", Boolean.valueOf(sinkTruncated));
            details.put("identityUnresolved", Integer.valueOf(identityUnresolved));
            details.put("elapsedMs", Long.valueOf(System.currentTimeMillis() - startedAt));
            record(defectId, projectId, AiAuditLogEventType.CHAIN_FUSION_SHADOW_OBSERVED,
                    AiAuditLogEventType.STATUS_SUCCESS, details);
            if (missing > 0) {
                Map<String, Object> missingDetails = new LinkedHashMap<String, Object>();
                missingDetails.put("checked", Integer.valueOf(expectation.auditReport.checkedChains));
                missingDetails.put("missing", Integer.valueOf(missing));
                missingDetails.put("byReason", expectation.auditReport.byReason.toString());
                missingDetails.put("scope", "shadow");
                record(defectId, projectId, AiAuditLogEventType.CHAIN_ENUM_MISSING_SAST,
                        AiAuditLogEventType.STATUS_FAILED, missingDetails);
            }
        } catch (Exception e) {
            log.warn("链融合 SHADOW 观察失败（不影响审计）defectId={}：{}", defectId, e.getMessage());
        }
    }

    private void record(Long defectId, Long projectId, String eventType, String status,
                        Map<String, Object> details) {
        try {
            AiAuditLogRecord record = AiAuditLogRecord.of(eventType, status)
                    .operator(LogUtils.resolveUsername())
                    .projectId(projectId)
                    .defectId(defectId);
            for (Map.Entry<String, Object> entry : details.entrySet()) {
                record = record.detail(entry.getKey(), entry.getValue());
            }
            aiAuditLogService.record(record);
        } catch (Exception e) {
            log.warn("链融合 SHADOW 事件写入失败 defectId={} event={}: {}", defectId, eventType, e.getMessage());
        }
    }
}
