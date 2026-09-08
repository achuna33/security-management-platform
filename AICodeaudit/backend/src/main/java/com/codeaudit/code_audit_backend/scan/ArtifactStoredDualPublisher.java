package com.codeaudit.code_audit_backend.scan;

import java.util.LinkedHashMap;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.common.event.AuditEvents;

/**
 * evt.artifact.stored 双写发布器（微服务改造 M1 事件链生产侧补全，见总体设计方案
 * §5.1 事件表 "上传入口 → scan-orchestrator：制品入库完成"）。
 *
 * <p>灰度开关：{@code audit.eventbus.enabled=true} 且
 * {@code audit.eventbus.artifact-stored-dual-publish=true}（均默认关）时，CI 制品
 * 上传入库（{@code ScanArtifactIngestService#ingest} 落盘 + 完整性校验 + FileInfo
 * 登记成功）即向 Redis Stream 双写一条 {@code evt.artifact.stored}——拆分期仅作
 * 观测与对账，不影响 JVM 内上传与任务受理主流程；scan-orchestrator 独立后上传入口
 * 随制品存储迁移，消费幂等由 eventId 去重 + artifactUri 自然键保证。
 *
 * <p>幂等口径：每次 ingest 均产生新的 uniqueFilename（UUID），即使命中既有任务
 * 重放（tryReplayExistingTask）制品也是新入库的，对应新事件，无需去重特判。
 *
 * <p>发布失败一律吞掉（WARN 日志）：双写是旁路，不允许影响制品入库主流程。
 */
@Component
public class ArtifactStoredDualPublisher {

    private static final Logger log = LoggerFactory.getLogger(ArtifactStoredDualPublisher.class);

    private final ObjectProvider<RedisStreamEventBus> eventBusProvider;
    private final EventBusProperties eventBusProperties;

    public ArtifactStoredDualPublisher(ObjectProvider<RedisStreamEventBus> eventBusProvider,
            EventBusProperties eventBusProperties) {
        this.eventBusProvider = eventBusProvider;
        this.eventBusProperties = eventBusProperties;
    }

    /** 双写发布入口；任何异常不外抛。 */
    public void publishIfEnabled(Long projectId, String uniqueFilename, String contentSha256,
            long size, String originalFilename) {
        if (!eventBusProperties.isArtifactStoredDualPublish()) {
            return;
        }
        RedisStreamEventBus eventBus = eventBusProvider.getIfAvailable();
        if (eventBus == null) {
            return;
        }
        try {
            if (!StringUtils.hasText(uniqueFilename) || !StringUtils.hasText(contentSha256)) {
                return;
            }
            Map<String, Object> payload = buildPayload(projectId, uniqueFilename, contentSha256,
                    size, originalFilename);
            eventBus.publish(AuditEvents.ARTIFACT_STORED, payload,
                    projectId != null ? String.valueOf(projectId) : "");
        } catch (Exception ex) {
            log.warn("evt.artifact.stored 双写发布失败（不影响主流程）: artifact={} err={}",
                    uniqueFilename, ex.getMessage());
        }
    }

    /** 契约载荷（required：artifactUri、sha256；uri 语义 local:&lt;key&gt;，见 ArtifactStore）。 */
    static Map<String, Object> buildPayload(Long projectId, String uniqueFilename,
            String contentSha256, long size, String originalFilename) {
        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("artifactUri", "local:" + uniqueFilename);
        payload.put("sha256", contentSha256);
        payload.put("size", size);
        if (projectId != null) {
            payload.put("projectId", projectId);
        }
        if (StringUtils.hasText(originalFilename)) {
            payload.put("originalFilename", originalFilename);
        }
        return payload;
    }
}
