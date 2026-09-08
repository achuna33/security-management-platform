package com.codeaudit.code_audit_backend.component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.SbomDocument;
import com.codeaudit.common.event.AuditEvents;

/**
 * evt.sca.completed 双写发布器（微服务改造 M4 决策前置件，见总体设计方案 §6.4
 * "不拆时 evt.sca.completed 由 platform-core 临时代发"与 §5.1 事件表）。
 *
 * <p>灰度开关：{@code audit.eventbus.enabled=true} 且
 * {@code audit.eventbus.sca-completed-dual-publish=true}（均默认关）时，SBOM 构建
 * 发布（{@code SbomBuildService#publishTask} 新建 READY 文档）即向 Redis Stream
 * 双写一条 {@code evt.sca.completed}——拆分期仅作观测与对账，不影响 JVM 内
 * SCA 台账主流程；finding-registry 独立后由事件驱动组件漏洞入台账，
 * 消费幂等由 eventId 去重 + sbomId 自然键保证。
 *
 * <p>幂等口径：publishTask 的"既有 READY 文档复用"早退分支不重复发布
 * （首次构建时已双写）；重建（deleteDocumentData 后新建）会产出新 sbomId，
 * 对应新事件。
 *
 * <p>发布失败一律吞掉（WARN 日志）：双写是旁路，不允许影响 SBOM 发布主流程。
 */
@Component
public class ScaCompletedDualPublisher {

    private static final Logger log = LoggerFactory.getLogger(ScaCompletedDualPublisher.class);

    private final ObjectProvider<RedisStreamEventBus> eventBusProvider;
    private final EventBusProperties eventBusProperties;

    public ScaCompletedDualPublisher(ObjectProvider<RedisStreamEventBus> eventBusProvider,
            EventBusProperties eventBusProperties) {
        this.eventBusProvider = eventBusProvider;
        this.eventBusProperties = eventBusProperties;
    }

    /** 双写发布入口；任何异常不外抛。 */
    public void publishIfEnabled(SbomDocument document, List<ComponentVulnerability> vulnerabilities) {
        if (!eventBusProperties.isScaCompletedDualPublish()) {
            return;
        }
        RedisStreamEventBus eventBus = eventBusProvider.getIfAvailable();
        if (eventBus == null) {
            return;
        }
        try {
            if (document == null || document.getId() == null) {
                return;
            }
            Map<String, Object> payload = buildPayload(document, vulnerabilities);
            eventBus.publish(AuditEvents.SCA_COMPLETED, payload, String.valueOf(document.getId()));
        } catch (Exception ex) {
            log.warn("evt.sca.completed 双写发布失败（不影响主流程）: sbomId={} err={}",
                    document != null ? document.getId() : null, ex.getMessage());
        }
    }

    /** 契约载荷（required：sbomId；componentVulns 按组件分组）。 */
    static Map<String, Object> buildPayload(SbomDocument document,
            List<ComponentVulnerability> vulnerabilities) {
        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("sbomId", document.getId());
        if (document.getProjectId() != null) {
            payload.put("projectId", document.getProjectId());
        }
        if (document.getComponentCount() != null) {
            payload.put("componentCount", document.getComponentCount());
        }
        List<Map<String, Object>> componentVulns = buildComponentVulns(vulnerabilities);
        if (!componentVulns.isEmpty()) {
            payload.put("componentVulns", componentVulns);
        }
        return payload;
    }

    /** 组件漏洞分组：{component, version, vulnIds[]}（契约 fixture 口径）。 */
    private static List<Map<String, Object>> buildComponentVulns(List<ComponentVulnerability> vulnerabilities) {
        Map<String, Map<String, Object>> byComponent = new LinkedHashMap<String, Map<String, Object>>();
        if (vulnerabilities == null) {
            return new ArrayList<Map<String, Object>>();
        }
        for (ComponentVulnerability vuln : vulnerabilities) {
            if (vuln == null || vuln.getVulnId() == null) {
                continue;
            }
            ProjectComponent component = vuln.getComponent();
            String name = component != null ? component.getPackageName() : null;
            String version = component != null ? component.getVersion() : null;
            String key = (name == null ? "?" : name) + "@" + (version == null ? "?" : version);
            Map<String, Object> row = byComponent.get(key);
            if (row == null) {
                row = new LinkedHashMap<String, Object>();
                row.put("component", name);
                row.put("version", version);
                row.put("vulnIds", new ArrayList<String>());
                byComponent.put(key, row);
            }
            @SuppressWarnings("unchecked")
            List<String> vulnIds = (List<String>) row.get("vulnIds");
            if (!vulnIds.contains(vuln.getVulnId())) {
                vulnIds.add(vuln.getVulnId());
            }
        }
        return new ArrayList<Map<String, Object>>(byComponent.values());
    }
}
