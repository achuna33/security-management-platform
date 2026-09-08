package com.codeaudit.code_audit_backend.finding;

import java.util.HashMap;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.common.event.AuditEvents;

/**
 * evt.finding.confirmed 双写发布器（微服务改造 M3 生产侧对拍首批，见总体设计方案 §7 M3
 * 与 contracts/events/schema/evt.finding.confirmed.schema.json）。
 *
 * <p>灰度开关：{@code audit.eventbus.enabled=true} 且
 * {@code audit.eventbus.finding-confirmed-dual-publish=true}（均默认关）时，台账状态
 * 首次流转为 confirmed 即向 Redis Stream 双写一条 {@code evt.finding.confirmed}——
 * M3 拆分期仅作观测与对账，不影响 JVM 内 vuln-ops 同步主流程；finding-registry
 * 独立后由事件驱动 vuln-ops 同步器/webhook，消费幂等由 eventId 去重 +
 * upsertPayloadHash（复用 VulnOpsFindingSyncService 的真实 upsert 载荷哈希）保证。
 *
 * <p>契约字段说明：vulnCode 在 schema 中为可选，当前台账实体无该字段，
 * 生产侧暂不产出，留待 finding-registry 侧按规则编码补充。
 *
 * <p>发布失败一律吞掉（WARN 日志）：双写是旁路，不允许影响状态流转。
 */
@Component
public class FindingConfirmedDualPublisher {

    private static final Logger log = LoggerFactory.getLogger(FindingConfirmedDualPublisher.class);

    private final ObjectProvider<RedisStreamEventBus> eventBusProvider;
    private final EventBusProperties eventBusProperties;
    private final ProjectFindingRepository projectFindingRepository;
    private final ObjectProvider<VulnOpsFindingSyncService> vulnOpsFindingSyncServiceProvider;

    public FindingConfirmedDualPublisher(ObjectProvider<RedisStreamEventBus> eventBusProvider,
            EventBusProperties eventBusProperties,
            ProjectFindingRepository projectFindingRepository,
            ObjectProvider<VulnOpsFindingSyncService> vulnOpsFindingSyncServiceProvider) {
        this.eventBusProvider = eventBusProvider;
        this.eventBusProperties = eventBusProperties;
        this.projectFindingRepository = projectFindingRepository;
        this.vulnOpsFindingSyncServiceProvider = vulnOpsFindingSyncServiceProvider;
    }

    /** 双写发布入口；任何异常不外抛。 */
    public void publishIfConfirmed(Long findingId, String oldStatus, String newStatus) {
        if (!eventBusProperties.isFindingConfirmedDualPublish()) {
            return;
        }
        if (!FindingStatus.CONFIRMED.getValue().equals(newStatus)
                || FindingStatus.CONFIRMED.getValue().equals(oldStatus)) {
            return;
        }
        RedisStreamEventBus eventBus = eventBusProvider.getIfAvailable();
        if (eventBus == null) {
            return;
        }
        try {
            ProjectFinding finding = projectFindingRepository.findById(findingId).orElse(null);
            if (finding == null) {
                return;
            }
            VulnOpsFindingSyncService syncService = vulnOpsFindingSyncServiceProvider.getIfAvailable();
            if (syncService == null) {
                return;
            }
            Map<String, Object> payload = buildPayload(finding, syncService.computeUpsertPayloadHash(finding));
            eventBus.publish(AuditEvents.FINDING_CONFIRMED, payload, String.valueOf(findingId));
        } catch (Exception ex) {
            log.warn("evt.finding.confirmed 双写发布失败（不影响主流程）: findingId={} err={}",
                    findingId, ex.getMessage());
        }
    }

    /** 契约载荷（required：findingId/upsertPayloadHash；severity 有值才带上）。 */
    static Map<String, Object> buildPayload(ProjectFinding finding, String upsertPayloadHash) {
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("findingId", finding.getId());
        payload.put("upsertPayloadHash", upsertPayloadHash);
        if (finding.getSeverity() != null) {
            payload.put("severity", finding.getSeverity());
        }
        return payload;
    }
}
