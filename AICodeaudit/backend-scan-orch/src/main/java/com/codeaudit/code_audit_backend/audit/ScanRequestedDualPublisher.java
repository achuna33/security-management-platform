package com.codeaudit.code_audit_backend.audit;

import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.codeaudit.code_audit_backend.eventbus.EventBusProperties;
import com.codeaudit.code_audit_backend.eventbus.RedisStreamEventBus;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.common.event.AuditEvents;

/**
 * evt.scan.requested 双写发布器（微服务改造 M1 第一步，见总体设计方案 §7 M1
 * "任务入口事件化 + 旧入口双写灰度"）。
 *
 * <p>灰度开关：{@code audit.eventbus.enabled=true} 且
 * {@code audit.eventbus.scan-dual-publish=true}（均默认关）时，扫描任务受理即
 * 向 Redis Stream 双写一条 {@code evt.scan.requested}——M0/M1 灰度期仅作观测与
 * 对账，不影响 JVM 内执行主流程；M1 消费方（scan-orchestrator）上线后按项目
 * 逐步切换为事件驱动，消费幂等由 eventId 去重 + task 状态机保证。
 *
 * <p>发布失败一律吞掉（WARN 日志）：双写是旁路，不允许影响任务受理。
 */
@Component
public class ScanRequestedDualPublisher {

    private static final Logger log = LoggerFactory.getLogger(ScanRequestedDualPublisher.class);

    private final ObjectProvider<RedisStreamEventBus> eventBusProvider;
    private final EventBusProperties eventBusProperties;
    private final AuditTaskService auditTaskService;
    private final ScanEventRoutingPolicy routingPolicy;

    // @Lazy 打破 auditTaskProcessor → publisher → auditTaskService(→ @Lazy auditTaskProcessor)
    // 的创建期循环（与 AuditTaskProcessor 对 AuditTaskService 的 @Lazy 注入同因）；
    // 发布仅发生在任务受理时，延迟解析无运行时代价。
    public ScanRequestedDualPublisher(ObjectProvider<RedisStreamEventBus> eventBusProvider,
            EventBusProperties eventBusProperties, @Lazy AuditTaskService auditTaskService,
            ScanEventRoutingPolicy routingPolicy) {
        this.eventBusProvider = eventBusProvider;
        this.eventBusProperties = eventBusProperties;
        this.auditTaskService = auditTaskService;
        this.routingPolicy = routingPolicy;
    }

    /** 双写发布入口；任何异常不外抛。 */
    public void publishIfEnabled(Long taskId) {
        if (!eventBusProperties.isScanRequestedDualPublish()) {
            return;
        }
        RedisStreamEventBus eventBus = eventBusProvider.getIfAvailable();
        if (eventBus == null) {
            return;
        }
        try {
            AuditTaskDTO task = auditTaskService.getAuditTaskById(taskId);
            if (task == null) {
                return;
            }
            if (!routingPolicy.shouldPublish(task.getProjectId())) {
                return;
            }
            Map<String, Object> payload = new HashMap<String, Object>();
            payload.put("taskId", taskId);
            payload.put("projectId", task.getProjectId());
            payload.put("engine", task.getEngine());
            if (task.getFilePath() != null) {
                // ArtifactStore uri 语义：local:<key>，key 为 uploads 根下的文件名
                payload.put("artifactUri",
                        "local:" + Paths.get(task.getFilePath()).getFileName());
            }
            eventBus.publish(AuditEvents.SCAN_REQUESTED, payload, String.valueOf(taskId));
        } catch (Exception ex) {
            log.warn("evt.scan.requested 双写发布失败（不影响主流程）: taskId={} err={}", taskId, ex.getMessage());
        }
    }
}
