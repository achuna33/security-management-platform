package com.codeaudit.common.event;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 核心事件名常量（微服务改造 M0，唯一事实源；payload schema 见 contracts/events/）。
 *
 * <p>Stream 名与事件名一致：事件 {@code evt.scan.requested} 写入同名 Redis Stream，
 * Consumer Group 按消费服务命名（如 scan-orchestrator）。
 */
public final class AuditEvents {

    /** 扫描任务请求：platform-core → scan-orchestrator。 */
    public static final String SCAN_REQUESTED = "evt.scan.requested";

    /** 扫描完成：scan-orchestrator → finding-registry / ai-audit-service。 */
    public static final String SCAN_COMPLETED = "evt.scan.completed";

    /** AI 审计候选就绪：scan-orchestrator → ai-audit-service。 */
    public static final String CANDIDATES_READY = "evt.candidates.ready";

    /** AI 审计结论产出：ai-audit-service → finding-registry。 */
    public static final String AUDIT_COMPLETED = "evt.audit.completed";

    /** 漏洞确认（台账终态确认）：finding-registry → vuln-ops 同步器 / webhook。 */
    public static final String FINDING_CONFIRMED = "evt.finding.confirmed";

    /** SCA 组件扫描完成：sca-intel → finding-registry。 */
    public static final String SCA_COMPLETED = "evt.sca.completed";

    /** 制品入库完成：上传入口 → scan-orchestrator。 */
    public static final String ARTIFACT_STORED = "evt.artifact.stored";

    private static final Set<String> ALL;

    static {
        Set<String> all = new LinkedHashSet<String>();
        all.add(SCAN_REQUESTED);
        all.add(SCAN_COMPLETED);
        all.add(CANDIDATES_READY);
        all.add(AUDIT_COMPLETED);
        all.add(FINDING_CONFIRMED);
        all.add(SCA_COMPLETED);
        all.add(ARTIFACT_STORED);
        ALL = Collections.unmodifiableSet(all);
    }

    private AuditEvents() {
    }

    public static Set<String> all() {
        return ALL;
    }

    public static boolean isKnown(String eventType) {
        return eventType != null && ALL.contains(eventType);
    }
}
