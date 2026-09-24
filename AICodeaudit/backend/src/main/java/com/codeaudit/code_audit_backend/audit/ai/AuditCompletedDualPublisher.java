package com.codeaudit.code_audit_backend.audit.ai;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.common.event.AuditEvents;

/**
 * evt.audit.completed 双写发布器（微服务改造 M2 生产侧事件链，见总体设计方案 §7 M2
 * 与 contracts/events/schema/evt.audit.completed.schema.json）。
 *
 * <p>灰度开关：{@code audit.eventbus.enabled=true} 且
 * {@code audit.eventbus.audit-completed-dual-publish=true}（均默认关）时，AI 审计结论
 * 落库（ai_audit_saved 链路）即向 Redis Stream 双写一条 {@code evt.audit.completed}——
 * M2 拆分期仅作观测与对账，不影响 JVM 内台账推进主流程；ai-audit-service 独立后由
 * 事件驱动 finding-registry 写审计结论，消费幂等由 eventId 去重 + findingId upsert 保证。
 *
 * <p>契约字段口径：findingId 为台账 ID（registry 未关联时无来源，跳过发布）；
 * isVulnerable 由归一化结论映射（{@link AiAuditAnswerParser#CONCLUSION_VULNERABLE} → true，
 * 其余含"需要人工复核"一律 false，原文保留在 verdict）；auditRef 取
 * {@code hit-defects:<defectId>}（AiAuditLogRecord 定位键）；confidence 当前链路无
 * 产出，schema 可选暂不携带。
 *
 * <p>发布失败一律吞掉（WARN 日志）：双写是旁路，不允许影响审计主流程。
 */
@Component
public class AuditCompletedDualPublisher {

    private static final Logger log = LoggerFactory.getLogger(AuditCompletedDualPublisher.class);

    private final ObjectProvider<RedisStreamEventBus> eventBusProvider;
    private final EventBusProperties eventBusProperties;

    public AuditCompletedDualPublisher(ObjectProvider<RedisStreamEventBus> eventBusProvider,
            EventBusProperties eventBusProperties) {
        this.eventBusProvider = eventBusProvider;
        this.eventBusProperties = eventBusProperties;
    }

    /**
     * 双写发布入口；任何异常不外抛。
     *
     * @param findingIdResolver 台账 ID 惰性解析（在旁路 try 块内执行，解析失败同样吞掉）
     */
    public void publishIfEnabled(Long defectId, Supplier<Long> findingIdResolver, String conclusion) {
        publishIfEnabled(defectId, findingIdResolver, conclusion, null);
    }

    /**
     * S2/TODO-070 PR-3：带扩展载荷的发布——extraPayload 的键并入契约载荷
     * （如 chainSummary 链级判定汇总），老消费方忽略新字段，向后兼容。
     */
    public void publishIfEnabled(Long defectId, Supplier<Long> findingIdResolver, String conclusion,
                                 Map<String, Object> extraPayload) {
        if (!eventBusProperties.isAuditCompletedDualPublish()) {
            return;
        }
        RedisStreamEventBus eventBus = eventBusProvider.getIfAvailable();
        if (eventBus == null) {
            return;
        }
        try {
            Long findingId = findingIdResolver != null ? findingIdResolver.get() : null;
            if (findingId == null) {
                log.debug("evt.audit.completed 跳过发布：defectId={} 未关联台账", defectId);
                return;
            }
            Map<String, Object> payload = buildPayload(defectId, findingId, conclusion);
            if (extraPayload != null && !extraPayload.isEmpty()) {
                payload.putAll(extraPayload);
            }
            eventBus.publish(AuditEvents.AUDIT_COMPLETED, payload, String.valueOf(findingId));
        } catch (Exception ex) {
            log.warn("evt.audit.completed 双写发布失败（不影响主流程）: defectId={} err={}",
                    defectId, ex.getMessage());
        }
    }

    /** 契约载荷（required：findingId/isVulnerable）。 */
    static Map<String, Object> buildPayload(Long defectId, Long findingId, String conclusion) {
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("findingId", findingId);
        payload.put("isVulnerable", AiAuditAnswerParser.CONCLUSION_VULNERABLE.equals(conclusion));
        if (conclusion != null) {
            payload.put("verdict", conclusion);
        }
        payload.put("auditRef", "hit-defects:" + defectId);
        return payload;
    }
}
